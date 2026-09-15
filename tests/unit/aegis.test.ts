// Aegis plugin unit tests.
//
// Vault fixtures are generated IN-TEST with the same construction the Aegis app
// uses (docs/vault.md + docs/decrypt.py): scrypt -> AES-256-GCM key wrapping ->
// AES-256-GCM db. All material is SYNTHETIC — the TOTP secret is the RFC 4648
// base32 encoding of "Hello!", a public test vector. No real seeds, ever.
// OFFLINE ONLY.
//
// Fast tests use scrypt n=1024; ONE test runs the real Aegis default
// (n=32768, r=8, p=1) to prove production parameters round-trip.

import { describe, it, expect } from "vitest";
import { randomUUID, randomBytes } from "node:crypto";
import { AegisPlugin } from "../../src/plugins/aegis/plugin.js";
import { parseAegisVault } from "../../src/plugins/aegis/vault-parser.js";
import { AEGIS_DEFAULT_SCRYPT } from "../../src/plugins/aegis/kdf.js";
import { scryptKeySync, aes256GcmEncrypt } from "../../src/utils/crypto-helpers.js";
import { detectWallet, getPlugin } from "../../src/identify/index.js";

const plugin = new AegisPlugin();

const TEST_PASSWORD = "Aegis_Synth3tic_2026!";
const TEST_SECRET = "JBSWY3DPEHPK3PXP"; // base32("Hello!") — public test vector.
const TEST_ISSUER = "ExampleCorp";
const TEST_NAME = "synthetic-test-account";

interface VaultOptions {
  n?: number;
  /** Add a second password slot with this password (multi-credential vault). */
  extraPasswordSlot?: string;
  entryCount?: number;
}

function makeDb(entryCount: number): string {
  const entries = [];
  for (let i = 0; i < entryCount; i++) {
    entries.push({
      type: "totp",
      uuid: randomUUID(),
      name: i === 0 ? TEST_NAME : `synthetic-${i}`,
      issuer: i === 0 ? TEST_ISSUER : `Issuer${i}`,
      note: "synthetic fixture",
      favorite: false,
      icon: null,
      icon_mime: null,
      icon_hash: null,
      info: { secret: TEST_SECRET, algo: "SHA1", digits: 6, period: 30 },
      groups: [],
    });
  }
  return JSON.stringify({ version: 3, entries, groups: [] });
}

/** Build an encrypted Aegis vault exactly like the app does (hex/base64 included). */
function makeVault(password: string, opts: VaultOptions = {}): string {
  const n = opts.n ?? 1024;
  const masterKey = randomBytes(32);
  const slots: unknown[] = [];

  const addPasswordSlot = (pw: string): void => {
    const salt = randomBytes(32);
    const slotKey = scryptKeySync(pw, salt, n, 8, 1, 32);
    const nonce = randomBytes(12);
    const wrapped = aes256GcmEncrypt(slotKey, nonce, masterKey);
    slotKey.fill(0);
    slots.push({
      type: 1,
      uuid: randomUUID(),
      key: wrapped.ciphertext.toString("hex"),
      key_params: { nonce: nonce.toString("hex"), tag: wrapped.tag.toString("hex") },
      n,
      r: 8,
      p: 1,
      salt: salt.toString("hex"),
    });
  };

  addPasswordSlot(password);
  if (opts.extraPasswordSlot) addPasswordSlot(opts.extraPasswordSlot);

  const dbNonce = randomBytes(12);
  const dbEnc = aes256GcmEncrypt(masterKey, dbNonce, Buffer.from(makeDb(opts.entryCount ?? 1), "utf8"));
  masterKey.fill(0);

  return JSON.stringify({
    version: 1,
    header: {
      slots,
      params: { nonce: dbNonce.toString("hex"), tag: dbEnc.tag.toString("hex") },
    },
    db: dbEnc.ciphertext.toString("base64"),
  });
}

function parse(text: string) {
  return plugin.parse({ kind: "text", text });
}

describe("Aegis vault parser", () => {
  it("parses a password-encrypted vault into normalized params", () => {
    const p = parseAegisVault({ kind: "text", text: makeVault(TEST_PASSWORD) });
    expect(p.vaultVersion).toBe(1);
    expect(p.slots).toHaveLength(1);
    expect(p.slots[0]!.n).toBe(1024);
    expect(p.slots[0]!.salt).toHaveLength(32);
    expect(p.slots[0]!.key).toHaveLength(32);
    expect(p.slots[0]!.keyNonce).toHaveLength(12);
    expect(p.slots[0]!.keyTag).toHaveLength(16);
    expect(p.dbCipher.length).toBeGreaterThan(0);
  });

  it("rejects non-JSON / wrong shape", () => {
    expect(() => parseAegisVault({ kind: "text", text: "not json" })).toThrow();
    expect(() => parseAegisVault({ kind: "text", text: "{}" })).toThrow();
  });

  it("rejects an UNENCRYPTED vault with a clear message (no password to recover)", () => {
    const plain = JSON.stringify({
      version: 1,
      header: { slots: null, params: null },
      db: { version: 3, entries: [], groups: [] },
    });
    expect(() => parseAegisVault({ kind: "text", text: plain })).toThrow(/not encrypted/);
  });

  it("rejects a vault with only biometric slots (Android Keystore — not offline-recoverable)", () => {
    const vault = JSON.parse(makeVault(TEST_PASSWORD));
    vault.header.slots = [
      {
        type: 2,
        uuid: randomUUID(),
        key: "ab".repeat(32),
        key_params: { nonce: "ab".repeat(12), tag: "ab".repeat(16) },
      },
    ];
    expect(() => parseAegisVault({ kind: "text", text: JSON.stringify(vault) })).toThrow(
      /biometric/
    );
  });
});

describe("Aegis verify (GCM tag on the wrapped master key is the oracle)", () => {
  it("verifies the correct password -> found:true", () => {
    const params = parse(makeVault(TEST_PASSWORD));
    expect(plugin.verify(TEST_PASSWORD, params)).toEqual({ found: true });
  });

  it("rejects wrong passwords -> found:false, NO throw", () => {
    const params = parse(makeVault(TEST_PASSWORD));
    expect(() => plugin.verify("wrong", params)).not.toThrow();
    expect(plugin.verify("wrong", params)).toEqual({ found: false });
    expect(plugin.verify(TEST_PASSWORD + "X", params)).toEqual({ found: false });
  });

  it("unlocks via ANY password slot (multi-credential vault)", () => {
    const params = parse(makeVault(TEST_PASSWORD, { extraPasswordSlot: "SecondSlot_2026!" }));
    expect(plugin.verify(TEST_PASSWORD, params)).toEqual({ found: true });
    expect(plugin.verify("SecondSlot_2026!", params)).toEqual({ found: true });
    expect(plugin.verify("neither", params)).toEqual({ found: false });
  });

  it("a tampered wrapped-key fails the tag check even with the right password", () => {
    const vault = JSON.parse(makeVault(TEST_PASSWORD));
    const keyHex: string = vault.header.slots[0].key;
    vault.header.slots[0].key = "ff" + keyHex.slice(2);
    const params = parse(JSON.stringify(vault));
    expect(plugin.verify(TEST_PASSWORD, params)).toEqual({ found: false });
  });
});

describe("Aegis decrypt (full)", () => {
  it("recovers the TOTP entries; secrets go to privateKeys, metadata to raw", () => {
    const params = parse(makeVault(TEST_PASSWORD, { entryCount: 2 }));
    const result = plugin.decrypt(TEST_PASSWORD, params);
    expect(result.walletType).toBe("aegis");
    expect(result.mnemonic).toBeNull();
    expect(result.privateKeys).toEqual([TEST_SECRET, TEST_SECRET]);
    expect(result.raw.found).toBe(true);
    expect(result.raw.entryCount).toBe(2);
    const entries = result.raw.entries as { issuer: string; info: Record<string, unknown> }[];
    expect(entries[0]!.issuer).toBe(TEST_ISSUER);
    expect(entries[0]!.info.digits).toBe(6);
    // Secrets must NOT leak into the non-sensitive raw metadata.
    expect(JSON.stringify(result.raw)).not.toContain(TEST_SECRET);
  });

  it("is defensive on a wrong password (no throw, no material)", () => {
    const params = parse(makeVault(TEST_PASSWORD));
    expect(() => plugin.decrypt("wrong", params)).not.toThrow();
    const result = plugin.decrypt("wrong", params);
    expect(result.mnemonic).toBeNull();
    expect(result.privateKeys).toHaveLength(0);
    expect(result.raw.found).toBe(false);
  });

  it("round-trips the REAL Aegis scrypt parameters (n=32768, r=8, p=1) once", () => {
    const params = parse(makeVault(TEST_PASSWORD, { n: AEGIS_DEFAULT_SCRYPT.N }));
    expect(plugin.verify(TEST_PASSWORD, params)).toEqual({ found: true });
    expect(plugin.verify("wrong", params)).toEqual({ found: false });
    const result = plugin.decrypt(TEST_PASSWORD, params);
    expect(result.privateKeys).toEqual([TEST_SECRET]);
  });
});

describe("Aegis detection + registry wiring", () => {
  it("detectWallet classifies the vault JSON as aegis (>= 0.9)", () => {
    const detection = detectWallet({ kind: "text", text: makeVault(TEST_PASSWORD) });
    expect(detection.type).toBe("aegis");
    expect(detection.confidence).toBeGreaterThanOrEqual(0.9);
  });

  it("detects an unencrypted Aegis vault as aegis too (lower confidence)", () => {
    const plain = JSON.stringify({
      version: 1,
      header: { slots: null, params: null },
      db: { version: 3, entries: [], groups: [] },
    });
    const detection = detectWallet({ kind: "text", text: plain });
    expect(detection.type).toBe("aegis");
    expect(detection.confidence).toBeGreaterThanOrEqual(0.9);
  });

  it("getPlugin resolves the registered aegis plugin", () => {
    const p = getPlugin("aegis");
    expect(p.type).toBe("aegis");
    expect(typeof p.verify).toBe("function");
    expect(typeof p.decrypt).toBe("function");
  });
});
