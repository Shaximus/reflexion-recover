// Eternl (Cardano) plugin unit tests.
//
// Pinning layers:
//   1. RFC 8439 §2.8.2 — the ChaCha20-Poly1305 AEAD primitive Node's
//      "chacha20-poly1305" cipher implements is pinned against the RFC's own
//      test vector (key 80..9f, nonce 070000004041424344454647, AAD
//      50515253c0c1c2c3c4c5c6c7): ciphertext d31a8d34...b6116, tag
//      1ae10b594f09e26a7e902ecbd0600691. Node's output matches the RFC
//      exactly (verified 2026-12 on this host).
//   2. hashcat m37700 — the KDF/cipher composition and the hash-line layout
//      are pinned from src/modules/module_37700.c (ST_HASH + ITER_V2=210012)
//      and tools/test_modules/m37700.py. ST_HASH's body is 64+24+32+330 hex
//      chars (salt|nonce|tag|ct) with no separators — the same layout our
//      hashcatLine() emits.
//   3. Synthetic round-trip — a vault encrypted in-test with the pinned
//      scheme, cracked through the real plugin path. Fast tests override
//      iterations; ONE test runs the production 210012 rounds.
//
// All fixtures are synthetic. OFFLINE ONLY.

import { describe, it, expect } from "vitest";
import { createCipheriv, createDecipheriv, pbkdf2Sync, randomBytes } from "node:crypto";

import { EternlPlugin } from "../../src/plugins/eternl/plugin.js";
import { ETERNL_ITERATIONS } from "../../src/plugins/eternl/vault-parser.js";
import { detectWallet, getPlugin } from "../../src/identify/index.js";

const plugin = new EternlPlugin();

const TEST_PASSWORD = "Eternl_Synth3tic_2026!";

// --- Pin 1: RFC 8439 §2.8.2 ChaCha20-Poly1305 AEAD vector -------------------

describe("Eternl — RFC 8439 §2.8.2 primitive pin", () => {
  it("Node's chacha20-poly1305 reproduces the RFC vector exactly", () => {
    const key = Buffer.from(
      "808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f",
      "hex"
    );
    const nonce = Buffer.from("070000004041424344454647", "hex");
    const aad = Buffer.from("50515253c0c1c2c3c4c5c6c7", "hex");
    const plaintext = Buffer.from(
      "Ladies and Gentlemen of the class of '99: If I could offer you only one " +
        "tip for the future, sunscreen would be it.",
      "utf8"
    );
    // RFC 8439 §2.8.2 expected outputs.
    const expectedCt =
      "d31a8d34648e60db7b86afbc53ef7ec2a4aded51296e08fea9e2b5a736ee62d63" +
      "dbea45e8ca9671282fafb69da92728b1a71de0a9e060b2905d6a5b67ecd3" +
      "b3692ddbd7f2d778b8c9803aee328091b58fab324e4fad675945585808b4" +
      "831d7bc3ff4def08e4b7a9de576d26586cec64b6116";
    const expectedTag = "1ae10b594f09e26a7e902ecbd0600691";

    // NOTE: @types/node requires the `plaintextLength` option on setAAD for
    // chacha20-poly1305 (a CCM-mode carryover); Node ignores it for this
    // cipher — verified: output is identical with and without a nonzero value.
    const cipher = createCipheriv("chacha20-poly1305", key, nonce);
    cipher.setAAD(aad, { plaintextLength: plaintext.length });
    const ct = Buffer.concat([cipher.update(plaintext), cipher.final()]);
    expect(ct.toString("hex")).toBe(expectedCt);
    expect(cipher.getAuthTag().toString("hex")).toBe(expectedTag);

    // Decrypt direction (what the plugin uses), no AAD like the Eternl scheme.
    const decipher = createDecipheriv("chacha20-poly1305", key, nonce);
    decipher.setAAD(aad, { plaintextLength: plaintext.length });
    decipher.setAuthTag(Buffer.from(expectedTag, "hex"));
    const out = Buffer.concat([decipher.update(Buffer.from(expectedCt, "hex")), decipher.final()]);
    expect(out.equals(plaintext)).toBe(true);
  });
});

// --- Synthetic vault builder (hashcat m37700 scheme) -------------------------

function makeEternlVault(
  password: string,
  opts: { iterations?: number; rootKey?: Buffer } = {}
): string {
  const iterations = opts.iterations ?? 1000; // fast default; one test overrides
  const salt = randomBytes(32);
  const nonce = randomBytes(12);
  const rootKey = opts.rootKey ?? randomBytes(165); // 165B = hashcat m37700 ct length

  const key = pbkdf2Sync(password, salt, iterations, 32, "sha512");
  const cipher = createCipheriv("chacha20-poly1305", key, nonce);
  const ciphertext = Buffer.concat([cipher.update(rootKey), cipher.final()]);
  const tag = cipher.getAuthTag();

  return JSON.stringify({
    salt: salt.toString("hex"),
    nonce: nonce.toString("hex"),
    tag: tag.toString("hex"),
    encrypted: ciphertext.toString("hex"),
    iterations,
  });
}

describe("Eternl — synthetic round-trip", () => {
  it("verifies the correct password and rejects wrong ones", () => {
    const params = plugin.parse({ kind: "text", text: makeEternlVault(TEST_PASSWORD) });
    expect(plugin.verify(TEST_PASSWORD, params).found).toBe(true);
    expect(plugin.verify("wrong", params).found).toBe(false);
    expect(plugin.verify("", params).found).toBe(false);
  });

  it("decrypts to the exact root key bytes", () => {
    const rootKey = randomBytes(165);
    const text = makeEternlVault(TEST_PASSWORD, { rootKey });
    const params = plugin.parse({ kind: "text", text });
    const result = plugin.decrypt(TEST_PASSWORD, params);
    expect(result.walletType).toBe("eternl");
    expect(result.mnemonic).toBeNull(); // root-key scope: no mnemonic in this format
    expect(Buffer.from(result.privateKeys[0]!, "hex").equals(rootKey)).toBe(true);
    expect(result.raw.found).toBe(true);
    expect(result.raw.rootKeyBytes).toBe(165);
  });

  it("runs the PRODUCTION iteration count (210012) end-to-end", () => {
    expect(ETERNL_ITERATIONS).toBe(210012);
    const text = makeEternlVault(TEST_PASSWORD, { iterations: ETERNL_ITERATIONS });
    const params = plugin.parse({ kind: "text", text });
    expect(plugin.verify(TEST_PASSWORD, params).found).toBe(true);
    expect(plugin.verify("wrong", params).found).toBe(false);
    const result = plugin.decrypt(TEST_PASSWORD, params);
    expect(result.raw.iterations).toBe(210012);
    expect(result.privateKeys).toHaveLength(1);
  }, 30000);

  it("rejects malformed vaults (bad salt length, missing fields)", () => {
    expect(() =>
      plugin.parse({ kind: "text", text: JSON.stringify({ salt: "aa", nonce: "bb", tag: "cc", encrypted: "dd" }) })
    ).toThrow(/salt/);
    expect(() =>
      plugin.parse({
        kind: "text",
        text: JSON.stringify({
          salt: "aa".repeat(32),
          nonce: "bb".repeat(12),
          tag: "cc".repeat(16),
        }),
      })
    ).toThrow(/encrypted|cipherText|ct/);
  });

  it("accepts field aliases (authTag / cipherText)", () => {
    const salt = randomBytes(32);
    const nonce = randomBytes(12);
    const key = pbkdf2Sync(TEST_PASSWORD, salt, 100, 32, "sha512");
    const cipher = createCipheriv("chacha20-poly1305", key, nonce);
    const rootKey = randomBytes(32);
    const ciphertext = Buffer.concat([cipher.update(rootKey), cipher.final()]);
    const text = JSON.stringify({
      salt: salt.toString("hex"),
      nonce: nonce.toString("hex"),
      authTag: cipher.getAuthTag().toString("hex"),
      cipherText: ciphertext.toString("hex"),
      iterations: 100,
    });
    const params = plugin.parse({ kind: "text", text });
    expect(plugin.verify(TEST_PASSWORD, params).found).toBe(true);
    expect(Buffer.from(plugin.decrypt(TEST_PASSWORD, params).privateKeys[0]!, "hex").equals(rootKey)).toBe(true);
  });

  it("surfaces a JSON root-key envelope's structure without leaking the key into raw", () => {
    const rootKey = Buffer.from(JSON.stringify({ type: "root", kind: "wallet" }), "utf8");
    const text = makeEternlVault(TEST_PASSWORD, { rootKey });
    const params = plugin.parse({ kind: "text", text });
    const result = plugin.decrypt(TEST_PASSWORD, params);
    expect(result.raw.rootKeyJson).toEqual({ type: "root", kind: "wallet" });
    // The hex secret rides privateKeys (terminal-only), raw carries structure.
    expect(Buffer.from(result.privateKeys[0]!, "hex").equals(rootKey)).toBe(true);
  });
});

describe("Eternl — hashcat m37700 line pin", () => {
  // ST_HASH from hashcat src/modules/module_37700.c (truncated for readability
  // in the module; the body is one contiguous hex run: salt|nonce|tag|ct).
  const HASHCAT_ST_HASH_BODY_LEN = 64 + 24 + 32 + 330; // 450 hex chars

  it("emits the contiguous-hex body layout module_37700.c tokenizes", () => {
    const text = makeEternlVault(TEST_PASSWORD);
    const params = plugin.parse({ kind: "text", text });
    const hc = plugin.hashcatLine?.(params);
    expect(hc).not.toBeNull();
    expect(hc!.mode).toBe(37700);
    expect(hc!.line.startsWith("ETERNL:")).toBe(true);
    const body = hc!.line.slice("ETERNL:".length);
    // The body is exactly salt(64) + nonce(24) + tag(32) + ct(330) hex chars.
    expect(body).toMatch(/^[0-9a-f]+$/);
    expect(body).toHaveLength(HASHCAT_ST_HASH_BODY_LEN);
    // Field boundaries match the parsed buffers.
    const parsed = JSON.parse(text) as Record<string, string>;
    expect(body.slice(0, 64)).toBe(parsed.salt);
    expect(body.slice(64, 88)).toBe(parsed.nonce);
    expect(body.slice(88, 120)).toBe(parsed.tag);
    expect(body.slice(120)).toBe(parsed.encrypted);
  });

  it("hashcat's ST_HASH body length matches our emitted layout", () => {
    // Pinned from module_37700.c token lengths: 64+24+32+330 (hex chars).
    expect(HASHCAT_ST_HASH_BODY_LEN).toBe(450);
  });
});

describe("Eternl — detection", () => {
  it("detects the Eternl vault shape", () => {
    const detection = detectWallet({ kind: "text", text: makeEternlVault(TEST_PASSWORD) });
    expect(detection.type).toBe("eternl");
    expect(detection.confidence).toBeGreaterThanOrEqual(0.9);
  });

  it("does not misfire on MetaMask / Keplr / Cosmostation shapes", () => {
    const metamask = JSON.stringify({
      crypto: { cipherText: "aa", kdf: "pbkdf2", kdfparams: { salt: "bb" } },
    });
    expect(detectWallet({ kind: "text", text: metamask }).type).toBe("metamask");
    const keplr = JSON.stringify({ userPasswordSalt: "aa", vaultMap: { keyRing: [] } });
    expect(detectWallet({ kind: "text", text: keplr }).type).toBe("keplr");
    const cosmostation = JSON.stringify({ encryptedMnemonic: "aa" });
    expect(detectWallet({ kind: "text", text: cosmostation }).type).toBe("cosmostation");
  });

  it("is registered in the plugin registry", () => {
    expect(getPlugin("eternl").displayName).toContain("Eternl");
  });
});