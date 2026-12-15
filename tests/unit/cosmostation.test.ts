// Cosmostation plugin unit tests.
//
// Two pinning layers:
//   1. PUBLISHED-VECTOR PIN — a real `openssl enc -aes-256-cbc -md md5`
//      envelope (CryptoJS's AES.encrypt(mnemonic, password) emits the exact
//      same OpenSSL EVP_BytesToKey-MD5 / "Salted__" base64 envelope) and the
//      openssl dgst sha512 of the same password. Generated with:
//        printf '%s' "<mnemonic>" | openssl enc -aes-256-cbc -md md5 -pass pass:Test_Pass_123 -base64 -A
//        printf 'Test_Pass_123' | openssl dgst -sha512 -r
//      (OpenSSL 3.x on this host; the "-md md5" KDF is 1-iteration
//      EVP_BytesToKey, which is CryptoJS's default for a string key.)
//   2. SYNTHETIC ROUND-TRIP — vaults encrypted in-test with the same scheme,
//      cracked through the real plugin path (parse -> verify -> decrypt).
//
// All fixtures are synthetic; no real user data. OFFLINE ONLY.

import { describe, it, expect } from "vitest";
import { createHash, createCipheriv, randomBytes } from "node:crypto";
import { CosmostationPlugin } from "../../src/plugins/cosmostation/plugin.js";
import { detectWallet, getPlugin } from "../../src/identify/index.js";

const plugin = new CosmostationPlugin();

const TEST_MNEMONIC =
  "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
const TEST_PASSWORD = "Test_Pass_123";

// --- Published OpenSSL pins (see header for the exact commands) ------------

/** openssl enc -aes-256-cbc -md md5 -pass pass:Test_Pass_123 -base64 -A output. */
const OPENSSL_ENVELOPE =
  "U2FsdGVkX1+2bvTH7BTEHOfuMCjPPCH1lfqdK+YMZxXiU9U4XuV7EzAAL0JgFhU0I0C4SILBeAUOeBIdyDYCQfuhVEmEDiwAtxZZsBwKRMbDP29OjaAFQ0G0VEgfcyr3hgGJc0xBVq8BaZhWbxZ73w==";
/** openssl dgst -sha512 of "Test_Pass_123". */
const OPENSSL_SHA512 =
  "97b756c5578fe3383fedb3de1b13bd47cb4afe599f3b5b378288f41eef8ec57ed3" +
  "dce0ca9622b79bb0eb6fc46e2b4b21dd8609187e18c89eed6b4c32c3fbd2dc";

// --- Synthetic CryptoJS-compatible envelope (encrypt side, for fixtures) ----

/**
 * EVP_BytesToKey-MD5 (OpenSSL / CryptoJS EvpKDF, keySize 32 + ivSize 16):
 * D_i = MD5(D_{i-1} || password || salt); key = D1||D2, iv = D3.
 * Verified against real `openssl enc -md md5` output (the pin below).
 */
function evpBytesToKeyMd5(password: Buffer, salt: Buffer): { key: Buffer; iv: Buffer } {
  const md5 = (...parts: Buffer[]): Buffer => {
    const h = createHash("md5");
    for (const part of parts) h.update(part);
    return h.digest();
  };
  const d1 = md5(password, salt);
  const d2 = md5(d1, password, salt);
  const d3 = md5(d2, password, salt);
  return { key: Buffer.concat([d1, d2]), iv: d3 };
}

/** Encrypt like CryptoJS.AES.encrypt(plaintext, password).toString(): base64 envelope. */
function cryptoJsEncrypt(plaintext: string, password: string): string {
  const salt = randomBytes(8);
  const { key, iv } = evpBytesToKeyMd5(Buffer.from(password, "utf8"), salt);
  const cipher = createCipheriv("aes-256-cbc", key, iv);
  const ct = Buffer.concat([cipher.update(plaintext, "utf8"), cipher.final()]);
  return Buffer.concat([Buffer.from("Salted__", "ascii"), salt, ct]).toString("base64");
}

function sha512Hex(text: string): string {
  return createHash("sha512").update(text, "utf8").digest("hex");
}

/** A vault JSON in the chrome.storage.local `userAccounts` shape. */
function makeVaultJson(password: string, mnemonic = TEST_MNEMONIC): string {
  return JSON.stringify({
    comparisonPasswordHash: sha512Hex(password),
    userAccounts: [
      {
        id: "synthetic-account",
        type: "MNEMONIC",
        name: "synthetic",
        index: "0",
        encryptedMnemonic: cryptoJsEncrypt(mnemonic, password),
        encryptedRestoreString: sha512Hex(mnemonic),
      },
    ],
  });
}

describe("Cosmostation — published OpenSSL pin", () => {
  it("decrypts a real openssl enc -md md5 envelope to the exact mnemonic", () => {
    const vault = {
      userAccounts: [
        {
          id: "pinned",
          type: "MNEMONIC",
          name: "pinned",
          index: "0",
          encryptedMnemonic: OPENSSL_ENVELOPE,
          encryptedRestoreString: sha512Hex(TEST_MNEMONIC),
        },
      ],
      comparisonPasswordHash: OPENSSL_SHA512,
    };
    const params = plugin.parse({ kind: "text", text: JSON.stringify(vault) });
    expect(plugin.verify(TEST_PASSWORD, params).found).toBe(true);
    const result = plugin.decrypt(TEST_PASSWORD, params);
    expect(result.mnemonic).toBe(TEST_MNEMONIC);
  });

  it("the sha512 pin matches node's sha512 of the same password", () => {
    // Proves the pinned digest is the standard SHA-512 the extension uses.
    expect(sha512Hex(TEST_PASSWORD)).toBe(OPENSSL_SHA512);
  });
});

describe("Cosmostation — synthetic round-trip", () => {
  it("verifies the correct password and rejects a wrong one", () => {
    const params = plugin.parse({ kind: "text", text: makeVaultJson(TEST_PASSWORD) });
    expect(plugin.verify(TEST_PASSWORD, params).found).toBe(true);
    expect(plugin.verify("Wrong Password!", params).found).toBe(false);
    expect(plugin.verify("", params).found).toBe(false);
  });

  it("decrypts the mnemonic and confirms it against the restore string", () => {
    const params = plugin.parse({ kind: "text", text: makeVaultJson(TEST_PASSWORD) });
    const result = plugin.decrypt(TEST_PASSWORD, params);
    expect(result.walletType).toBe("cosmostation");
    expect(result.mnemonic).toBe(TEST_MNEMONIC);
    expect(result.password).toBe(TEST_PASSWORD);
    // The restore-string check passed implicitly; raw carries counts only.
    expect(result.raw.decryptedCount).toBe(1);
  });

  it("recovers multiple accounts (extra mnemonics ride in privateKeys)", () => {
    const second =
      "zone zebra zig oops hollow habit side hub shield pity toddler dust";
    const vault = JSON.parse(makeVaultJson(TEST_PASSWORD)) as Record<string, unknown>;
    (vault.userAccounts as unknown[]).push({
      id: "second",
      type: "MNEMONIC",
      name: "second",
      index: "1",
      encryptedMnemonic: cryptoJsEncrypt(second, TEST_PASSWORD),
      encryptedRestoreString: sha512Hex(second),
    });
    const params = plugin.parse({ kind: "text", text: JSON.stringify(vault) });
    const result = plugin.decrypt(TEST_PASSWORD, params);
    expect(result.mnemonic).toBe(TEST_MNEMONIC);
    expect(result.privateKeys).toEqual([second]);
    expect(result.raw.accountCount).toBe(2);
  });

  it("works without a comparisonPasswordHash (trial-decrypt fallback)", () => {
    const vault = JSON.parse(makeVaultJson(TEST_PASSWORD)) as Record<string, unknown>;
    delete vault.comparisonPasswordHash;
    const params = plugin.parse({ kind: "text", text: JSON.stringify(vault) });
    expect(plugin.verify(TEST_PASSWORD, params).found).toBe(true);
    expect(plugin.verify("nope", params).found).toBe(false);
    expect(plugin.decrypt(TEST_PASSWORD, params).mnemonic).toBe(TEST_MNEMONIC);
  });

  it("works with the top-level single-account export shape", () => {
    const vault = {
      encryptedMnemonic: cryptoJsEncrypt(TEST_MNEMONIC, TEST_PASSWORD),
      encryptedRestoreString: sha512Hex(TEST_MNEMONIC),
      comparisonPasswordHash: sha512Hex(TEST_PASSWORD),
    };
    const params = plugin.parse({ kind: "text", text: JSON.stringify(vault) });
    expect(plugin.verify(TEST_PASSWORD, params).found).toBe(true);
    expect(plugin.decrypt(TEST_PASSWORD, params).mnemonic).toBe(TEST_MNEMONIC);
  });

  it("throws on a vault with no encryptedMnemonic", () => {
    expect(() => plugin.parse({ kind: "text", text: JSON.stringify({ foo: 1 }) })).toThrow();
  });

  it("hashcatLine is null (single-MD5 KDF — GPU offload buys nothing)", () => {
    const params = plugin.parse({ kind: "text", text: makeVaultJson(TEST_PASSWORD) });
    expect(plugin.hashcatLine?.(params)).toBeNull();
  });
});

describe("Cosmostation — detection", () => {
  it("detects the userAccounts vault shape", () => {
    const detection = detectWallet({ kind: "text", text: makeVaultJson(TEST_PASSWORD) });
    expect(detection.type).toBe("cosmostation");
    expect(detection.confidence).toBeGreaterThanOrEqual(0.9);
  });

  it("detects the top-level export shape", () => {
    const text = JSON.stringify({
      encryptedMnemonic: cryptoJsEncrypt(TEST_MNEMONIC, TEST_PASSWORD),
    });
    expect(detectWallet({ kind: "text", text }).type).toBe("cosmostation");
  });

  it("does not misfire on the other JSON formats", () => {
    // Keplr / MetaMask / Electrum / Aegis shapes must stay theirs.
    const keplr = JSON.stringify({ userPasswordSalt: "aa", vaultMap: { keyRing: [] } });
    expect(detectWallet({ kind: "text", text: keplr }).type).toBe("keplr");
    const metamask = JSON.stringify({
      KeyringController: { vault: "{}" },
    });
    expect(detectWallet({ kind: "text", text: metamask }).type).toBe("metamask");
    const electrum = JSON.stringify({ wallet_type: "standard" });
    expect(detectWallet({ kind: "text", text: electrum }).type).toBe("electrum");
  });

  it("is registered in the plugin registry", () => {
    expect(getPlugin("cosmostation").displayName).toContain("Cosmostation");
  });
});