// Aegis vault parser — shape normalization for Aegis Authenticator vaults.
//
// Format reference (Aegis docs/vault.md, vault format version 1):
//   {
//     "version": 1,
//     "header": {
//       "slots":  [ { "type": 1, "uuid", "key", "key_params": {nonce,tag},
//                    "n", "r", "p", "salt" }, ... ],
//       "params": { "nonce": hex, "tag": hex }
//     },
//     "db": "<base64 ciphertext>"
//   }
//
// - Password slots (type 1) wrap the 32-byte master key with a
//   scrypt(password, salt, N=n, r, p, 32)-derived key under AES-256-GCM.
// - Biometric slots (type 2) are backed by the Android Keystore and are NOT
//   recoverable offline — they are counted and skipped.
// - The `db` field is the Base64-encoded AES-256-GCM ciphertext of the vault
//   contents; header.params carries its nonce/tag (hex). (Note: db is base64,
//   while every nonce/tag/key/salt is hex — per the official decrypt.py.)
// - `slots: null` + `params: null` means the vault is NOT encrypted — there is
//   no password to recover and parse() says so loudly.
//
// OFFLINE ONLY. Pure parsing; no crypto beyond hex/base64 decoding.

import { readFileSync } from "node:fs";
import type { WalletInput } from "../../types/wallet.js";

/** One Aegis password slot (type 1) — everything needed to try a password. */
export interface AegisPasswordSlot {
  uuid: string;
  /** Encrypted master key (32 bytes once unwrapped). */
  key: Buffer;
  keyNonce: Buffer;
  keyTag: Buffer;
  /** scrypt cost parameters (Aegis defaults: n=32768, r=8, p=1). */
  n: number;
  r: number;
  p: number;
  salt: Buffer;
}

/** Everything verify()/decrypt() need, normalized to Buffers. */
export interface AegisCryptoParams {
  vaultVersion: number;
  slots: AegisPasswordSlot[];
  /** Biometric slots present (unusable offline — informational only). */
  biometricSlots: number;
  dbNonce: Buffer;
  dbTag: Buffer;
  /** Base64-decoded vault ciphertext. */
  dbCipher: Buffer;
  raw: Record<string, unknown>;
}

function inputToText(input: WalletInput): string {
  if (input.kind === "text") return input.text;
  if (input.kind === "buffer") return input.data.toString("utf8");
  return readFileSync(input.path, "utf8");
}

function isPlainObject(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function fail(message: string): never {
  throw new Error(`aegis: ${message}`);
}

function hexToBuffer(value: unknown, field: string, expectedLen?: number): Buffer {
  if (typeof value !== "string" || !/^[0-9a-fA-F]*$/.test(value) || value.length % 2 !== 0) {
    fail(`field "${field}" is not valid hex`);
  }
  const buf = Buffer.from(value, "hex");
  if (expectedLen !== undefined && buf.length !== expectedLen) {
    fail(`field "${field}" must be ${expectedLen} bytes, got ${buf.length}`);
  }
  return buf;
}

function reqPositiveInt(value: unknown, field: string): number {
  if (typeof value !== "number" || !Number.isInteger(value) || value < 1) {
    fail(`field "${field}" must be a positive integer`);
  }
  return value;
}

/**
 * Parse an Aegis vault into normalized crypto parameters.
 * Throws on anything that is not an encrypted Aegis vault.
 */
export function parseAegisVault(input: WalletInput): AegisCryptoParams {
  let json: unknown;
  try {
    json = JSON.parse(inputToText(input));
  } catch {
    fail("input is not valid JSON");
  }
  if (!isPlainObject(json)) fail("vault root is not a JSON object");
  if (json.version !== 1) fail("unsupported vault version (expected 1)");

  const header = json.header;
  if (!isPlainObject(header)) fail('missing "header" object');
  if (header.slots === null && header.params === null) {
    fail(
      "vault is not encrypted (slots/params are null) — " +
        "read the db field directly, no password recovery needed"
    );
  }
  if (!Array.isArray(header.slots)) fail("header.slots is not an array");
  if (!isPlainObject(header.params)) fail("missing header.params (db nonce/tag)");

  const slots: AegisPasswordSlot[] = [];
  let biometricSlots = 0;
  for (const rawSlot of header.slots) {
    if (!isPlainObject(rawSlot)) fail("slot is not an object");
    if (rawSlot.type === 2) {
      // Android Keystore-backed — cannot be unlocked offline.
      biometricSlots++;
      continue;
    }
    if (rawSlot.type !== 1) continue; // raw/unknown slot types are not password slots.
    const keyParams = rawSlot.key_params;
    if (!isPlainObject(keyParams)) fail("password slot missing key_params");
    const n = reqPositiveInt(rawSlot.n, "n");
    const r = reqPositiveInt(rawSlot.r, "r");
    const p = reqPositiveInt(rawSlot.p, "p");
    // Refuse absurd KDF parameters before they OOM the process
    // (scrypt needs ~128*N*r bytes; cap at 1 GiB).
    if (128 * n * r > 1024 * 1024 * 1024) {
      fail(`scrypt parameters too large (n=${n}, r=${r})`);
    }
    slots.push({
      uuid: typeof rawSlot.uuid === "string" ? rawSlot.uuid : "unknown",
      key: hexToBuffer(rawSlot.key, "slot.key", 32),
      keyNonce: hexToBuffer(keyParams.nonce, "slot.key_params.nonce", 12),
      keyTag: hexToBuffer(keyParams.tag, "slot.key_params.tag", 16),
      n,
      r,
      p,
      salt: hexToBuffer(rawSlot.salt, "slot.salt"),
    });
  }

  if (slots.length === 0) {
    fail(
      biometricSlots > 0
        ? "no password slots — only biometric (Android Keystore) slots, which cannot be recovered offline"
        : "no password slots found"
    );
  }

  const params = header.params;
  const db = json.db;
  if (typeof db !== "string") fail('"db" is not a base64 string (is this vault encrypted?)');

  return {
    vaultVersion: 1,
    slots,
    biometricSlots,
    dbNonce: hexToBuffer(params.nonce, "header.params.nonce", 12),
    dbTag: hexToBuffer(params.tag, "header.params.tag", 16),
    dbCipher: Buffer.from(db, "base64"),
    raw: json,
  };
}
