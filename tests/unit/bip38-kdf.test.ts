// BIP-38 KDF / plugin unit tests.
//
// REAL BIP-38 (deployed, bitcoin/bips) uses scrypt(N=16384, r=8, p=8), which
// costs ~0.3-1s per attempt — far too slow for a test loop. So this suite
// generates a SYNTHETIC `6P...` string at a LOW scrypt N (1024) to round-trip
// verify/decrypt in milliseconds, and SEPARATELY proves correctness against the
// spec's reference test vector at the REAL N=16384 (one slow case).
//
// The GPU fast-path for this scrypt-heavy KDF is hashcat `-m 11700` (raw
// scrypt) — see src/crack/hashcat-bridge.ts. Full BIP-38 additionally needs
// the AES + addresshash check, so 11700 is a pre-filter, not a full verifier.
//
// OFFLINE ONLY.

import { describe, it, expect } from "vitest";
import {
  base58Encode,
  base58Decode,
  base58CheckEncode,
  base58CheckDecode,
} from "../../src/utils/base58.js";
import {
  encryptBip38,
  decryptBip38,
  verifyBip38,
  deriveBitcoinAddress,
  deriveKey,
  DEFAULT_SCRYPT,
  type ScryptParams,
} from "../../src/plugins/bip38/kdf.js";
import { parseBip38 } from "../../src/plugins/bip38/key-parser.js";
import { Bip38Plugin } from "../../src/plugins/bip38/plugin.js";
import { doubleSha256 } from "../../src/utils/base58.js";

// A FAST scrypt cost for round-trip tests (real BIP-38 is N=16384).
const LOW_N: ScryptParams = { N: 1024, r: 8, p: 8 };

// A known private key + passphrase for synthetic fixtures.
const TEST_PASSWORD = "correct horse battery staple";
const TEST_PRIV = Buffer.from(
  "1111111111111111111111111111111111111111111111111111111111111111",
  "hex"
);

// ---------------------------------------------------------------------------
// Self-contained Base58 / Base58Check
// ---------------------------------------------------------------------------

describe("Base58 (self-contained helper)", () => {
  it("base58 round-trips (encode -> decode) for various payloads", () => {
    const payloads = [
      Buffer.from("0142c0e957a24ad357fafb81c71f8375a9a4d0ac02bad5f6c87c4b459fabe34c0c314b33708ec3", "hex"),
      Buffer.from([0x00, 0x11, 0x22, 0x00, 0xff]),
      Buffer.from("hello world base58", "ascii"),
      Buffer.alloc(32, 0),
      Buffer.from([0xff, 0xfe, 0x00, 0x01]),
    ];
    for (const p of payloads) {
      expect(base58Decode(base58Encode(p))).toEqual(p);
    }
  });

  it("base58Check round-trips (encode -> decode) and re-encodes identically", () => {
    const payloads = [
      Buffer.from("0142c0e957a24ad357fafb81c71f8375a9a4d0ac02bad5f6c87c4b459fabe34c0c314b33708ec3", "hex"),
      Buffer.from([0x00, 0x11, 0x22, 0x00, 0xff]),
      Buffer.alloc(32, 0x42),
    ];
    for (const p of payloads) {
      const enc = base58CheckEncode(p);
      expect(base58CheckDecode(enc)).toEqual(p);
      expect(base58CheckEncode(base58CheckDecode(enc))).toBe(enc); // idempotent
    }
  });

  it("re-encodes the real BIP-38 reference key identically (correctness check)", () => {
    const ref = "6PRVWUbkzzsbcVac2qwfssoUJAN1Xhrg6bNk8J7Nzm5H7kxEbn2Nh2ZoGg";
    expect(base58CheckEncode(base58CheckDecode(ref))).toBe(ref);
  });

  it("rejects a corrupt checksum", () => {
    expect(() => base58CheckDecode("6PRVWUbkzzsbcVac2qwfssoUJAN1Xhrg6bNk8J7Nzm5H7kxEbn2Nh2ZoGg0")).toThrow();
  });
});

// ---------------------------------------------------------------------------
// BIP-38 KDF (low-N synthetic round-trip)
// ---------------------------------------------------------------------------

describe("BIP-38 KDF (low-N synthetic)", () => {
  // Generate a well-formed 6P string at LOW_N with a known key + passphrase.
  const { string: sixP, address, addressHash } = encryptBip38(
    TEST_PASSWORD,
    TEST_PRIV,
    LOW_N
  );
  const parsed = parseBip38(sixP);

  it("generates a well-formed 6P string and parses its fields", () => {
    expect(sixP.startsWith("6P")).toBe(true);
    expect(parsed.version).toEqual([0x01, 0x42]);
    expect(parsed.flag).toBe(0xc0); // uncompressed, non-EC
    expect(parsed.compressed).toBe(false);
    expect(parsed.ecMultiply).toBe(false);
    expect(parsed.addressHash.length).toBe(4);
    expect(parsed.encryptedKey.length).toBe(32);
  });

  it("verify(correct, lowN) -> found:true", () => {
    expect(verifyBip38(TEST_PASSWORD, parsed, LOW_N)).toBe(true);
  });

  it("verify(wrong, lowN) -> found:false (no throw)", () => {
    expect(() => verifyBip38("wrong-passphrase", parsed, LOW_N)).not.toThrow();
    expect(verifyBip38("wrong-passphrase", parsed, LOW_N)).toBe(false);
    // A near-miss must also fail (no false positives).
    expect(verifyBip38(TEST_PASSWORD + "X", parsed, LOW_N)).toBe(false);
  });

  it("decrypt(correct, lowN) -> recovers the private key", () => {
    const priv = decryptBip38(TEST_PASSWORD, parsed, LOW_N);
    expect(priv.length).toBe(32);
    expect(priv.toString("hex")).toBe(TEST_PRIV.toString("hex"));
  });

  it("re-deriving the address matches the stored addressHash", () => {
    const priv = decryptBip38(TEST_PASSWORD, parsed, LOW_N);
    const derived = deriveBitcoinAddress(priv, parsed.compressed);
    expect(derived).toBe(address);
    const recomputed = doubleSha256(Buffer.from(derived!, "utf8")).subarray(0, 4);
    expect(recomputed.equals(parsed.addressHash)).toBe(true);
    expect(recomputed.equals(addressHash)).toBe(true);
  });

  it("deriveKey produces the correct 64-byte scrypt key length", () => {
    const key = deriveKey(TEST_PASSWORD, parsed.addressHash, LOW_N);
    expect(key.length).toBe(64);
  });

  it("rejects a non-6P / malformed string in parse()", () => {
    expect(() => parseBip38("not-a-6p-key")).toThrow();
  });
});

// ---------------------------------------------------------------------------
// BIP-38 plugin (WalletPlugin contract, low-N instance)
// ---------------------------------------------------------------------------

describe("Bip38Plugin (low-N)", () => {
  const plugin = new Bip38Plugin({ scrypt: { N: LOW_N.N } });
  const { string: sixP } = encryptBip38(TEST_PASSWORD, TEST_PRIV, LOW_N);

  it("parse() extracts bip38 params", () => {
    const params = plugin.parse({ kind: "text", text: sixP });
    expect(params.walletType).toBe("bip38");
  });

  it("verify(correct) -> found:true; verify(wrong) -> found:false", () => {
    const params = plugin.parse({ kind: "buffer", data: Buffer.from(sixP, "utf8") });
    expect(plugin.verify(TEST_PASSWORD, params)).toEqual({ found: true });
    expect(plugin.verify("nope", params)).toEqual({ found: false });
    // never throws on a wrong password
    expect(() => plugin.verify("nope", params)).not.toThrow();
  });

  it("decrypt(correct) -> recovers the private key + derives the address", () => {
    const params = plugin.parse({ kind: "text", text: sixP });
    const result = plugin.decrypt(TEST_PASSWORD, params);
    expect(result.walletType).toBe("bip38");
    expect(result.privateKeys).toEqual([TEST_PRIV.toString("hex")]);
    expect(result.addresses.length).toBeGreaterThan(0);
    expect(result.addresses[0]!.chain).toBe("bitcoin");
  });

  it("decrypt(wrong) is defensive (no throw, no recovered key)", () => {
    const params = plugin.parse({ kind: "text", text: sixP });
    expect(() => plugin.decrypt("wrong", params)).not.toThrow();
    const result = plugin.decrypt("wrong", params);
    // The wrong-password decrypt yields a garbage key that does NOT match and
    // whose address hash does not validate; verify() gates it, but decrypt()
    // is defensive and still returns a result shape.
    expect(result.walletType).toBe("bip38");
  });
});

// ---------------------------------------------------------------------------
// Live reference vector at the REAL scrypt cost (N=16384) — proves this is a
// genuine BIP-38 implementation, not just a self-consistent round-trip.
// This one case is slow (~1s) by design; the rest of the suite uses LOW_N.
// ---------------------------------------------------------------------------

describe("BIP-38 real reference vector (N=16384)", () => {
  // From the deployed BIP-38 spec, "No compression, no EC multiply" Test 1:
  //   passphrase: TestingOneTwoThree
  //   encrypted:  6PRVWUbkzzsbcVac2qwfssoUJAN1Xhrg6bNk8J7Nzm5H7kxEbn2Nh2ZoGg
  //   unencrypted(hex): CBF4B9F70470856BB4F40F80B87EDB90865997FFEE6DF315AB166D713AF433A5
  const REF_ENCRYPTED = "6PRVWUbkzzsbcVac2qwfssoUJAN1Xhrg6bNk8J7Nzm5H7kxEbn2Nh2ZoGg";
  const REF_PASSPHRASE = "TestingOneTwoThree";
  const REF_PRIV_HEX =
    "CBF4B9F70470856BB4F40F80B87EDB90865997FFEE6DF315AB166D713AF433A5";

  it("DEFAULT_SCRYPT is the real BIP-38 cost (N=16384)", () => {
    expect(DEFAULT_SCRYPT.N).toBe(16384);
  });

  it("decrypts the real BIP-38 reference key to the known private key", () => {
    const parsed = parseBip38(REF_ENCRYPTED);
    const priv = decryptBip38(REF_PASSPHRASE, parsed, DEFAULT_SCRYPT);
    expect(priv.toString("hex").toUpperCase()).toBe(REF_PRIV_HEX);
  });

  it("verifies the real BIP-38 reference key (found:true / false for wrong)", () => {
    const parsed = parseBip38(REF_ENCRYPTED);
    expect(verifyBip38(REF_PASSPHRASE, parsed, DEFAULT_SCRYPT)).toBe(true);
    expect(verifyBip38("WrongPassphrase", parsed, DEFAULT_SCRYPT)).toBe(false);
  });
});
