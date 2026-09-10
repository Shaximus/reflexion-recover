// Keplr vault parser.
//
// A Keplr wallet stores its encrypted material in the browser/LevelDB record
// `vault/userPasswordSalt`. That record is a JSON object (the "extracted form")
// shaped roughly like:
//
//   {
//     "userPasswordSalt":  "5eb51899...",   // hex, 16 bytes
//     "userPasswordMac":   "9710aec3...",   // hex, 32 bytes  (fast-path MAC)
//     "passwordCipher":    "a5b49651...",   // hex, 32 bytes  (AES-CTR of master password)
//     "aesCounterSalt":    "58540b87...",   // hex, 16 bytes
//     "aesCounterCipher":  "7aa61174...",   // hex, 16 bytes  (AES-CTR of aes counter)
//     "vaultMap": {
//       "keyRing": [
//         {
//           "id": "46b9c1ca...",
//           "insensitive": { "pubKey-m/44'/118'/0'/0/0": "023684...", ... },
//           "sensitive": "__uint8array__b9449881..."   // hex, prefix to strip
//         }
//       ]
//     }
//   }
//
// This module normalizes that JSON — plus a "plain" layout where the same fields
// may appear without the `vaultMap` wrapper — into a typed set of Buffers the KDF
// chain consumes directly. No network access. No wallet logic beyond parsing.

import { readFileSync } from "node:fs";
import type { WalletInput } from "../../types/wallet.js";

/** A single entry in the Keplr key ring, normalized to the fields we need. */
export interface KeplrKeyRing {
  id: string;
  /** Ciphertext hex of the sensitive payload, with the `__uint8array__` prefix removed. */
  sensitiveHex: string;
  /** Compressed secp256k1 pubkey at `m/44'/118'/0'/0/0` (hex), if the vault stored one. */
  cosmosPubKey: string | null;
  coinType: number;
  keyRingName: string | null;
  bip44Path: { account: number; addressIndex: number; change: number };
  /** The non-sensitive structural record (safe to expose in a report). */
  insensitive: Record<string, unknown>;
}

/**
 * Fully normalized Keplr vault parameters. All sensitive fields are Buffers so
 * the KDF chain can use them without re-decoding. The `raw` field holds the
 * original parsed JSON for reference (non-sensitive structural data only).
 */
export interface KeplrVaultParams {
  userPasswordSalt: Buffer;
  userPasswordMac: Buffer;
  passwordCipher: Buffer;
  aesCounterSalt: Buffer;
  aesCounterCipher: Buffer;
  keyRings: KeplrKeyRing[];
  raw: Record<string, unknown>;
}

// ---------------------------------------------------------------------------
// Input handling
// ---------------------------------------------------------------------------

/** Extract the raw JSON text from any WalletInput form. Offline only. */
function inputToText(input: WalletInput): string {
  if (input.kind === "text") return input.text;
  if (input.kind === "buffer") return input.data.toString("utf8");
  if (input.kind === "path") return readFileSync(input.path, "utf8");
  // The union is exhausted above; this is only reachable for malformed input.
  throw new Error("Unsupported WalletInput kind");
}

function isPlainObject(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

// ---------------------------------------------------------------------------
// Field decoding
// ---------------------------------------------------------------------------

/** Decode a hex string to a Buffer. Throws on odd-length / non-hex input. */
function hexToBuffer(hex: string): Buffer {
  return Buffer.from(hex, "hex");
}

/** Require a hex string field, or throw a clear parse error. */
function requireHex(obj: Record<string, unknown>, key: string, label: string): string {
  const value = obj[key];
  if (typeof value !== "string" || value.length === 0) {
    throw new Error(`Keplr vault missing or malformed field: ${label}`);
  }
  return value;
}

const UINT8ARRAY_PREFIX = "__uint8array__";

/** Strip the `__uint8array__` prefix from a sensitive payload, if present. */
function stripUint8ArrayPrefix(s: string): string {
  return s.startsWith(UINT8ARRAY_PREFIX) ? s.slice(UINT8ARRAY_PREFIX.length) : s;
}

const COSMOS_PUBKEY_KEY = "pubKey-m/44'/118'/0'/0/0";
const COSMOS_COIN_TYPE = 118;

/**
 * Normalize one key-ring record. Handles both the extracted form (with
 * `__uint8array__` prefix) and a plain form where `sensitive` is bare hex.
 */
function normalizeKeyRing(entry: Record<string, unknown>): KeplrKeyRing {
  const id = typeof entry.id === "string" ? entry.id : "";
  const sensitiveRaw = entry.sensitive;
  if (typeof sensitiveRaw !== "string") {
    throw new Error(`Keplr keyRing entry has non-string sensitive payload`);
  }
  const sensitiveHex = stripUint8ArrayPrefix(sensitiveRaw).trim();
  if (sensitiveHex.length === 0) {
    throw new Error(`Keplr keyRing entry has empty sensitive payload`);
  }

  const insensitive = isPlainObject(entry.insensitive) ? entry.insensitive : {};
  const cosmosPubKey = typeof insensitive[COSMOS_PUBKEY_KEY] === "string"
    ? (insensitive[COSMOS_PUBKEY_KEY] as string)
    : null;

  const bip44PathRaw = isPlainObject(insensitive.bip44Path)
    ? (insensitive.bip44Path as Record<string, unknown>)
    : {};
  const account = typeof bip44PathRaw.account === "number" ? bip44PathRaw.account : 0;
  const addressIndex = typeof bip44PathRaw.addressIndex === "number"
    ? bip44PathRaw.addressIndex
    : 0;
  const change = typeof bip44PathRaw.change === "number" ? bip44PathRaw.change : 0;

  return {
    id,
    sensitiveHex,
    cosmosPubKey,
    coinType: COSMOS_COIN_TYPE,
    keyRingName: typeof insensitive.keyRingName === "string"
      ? (insensitive.keyRingName as string)
      : null,
    bip44Path: { account, addressIndex, change },
    insensitive,
  };
}

/**
 * Collect the key-ring array from either the extracted layout
 * (`vaultMap.keyRing`) or a plain layout (top-level `keyRing`).
 */
function collectKeyRings(raw: Record<string, unknown>): KeplrKeyRing[] {
  const vaultMap = isPlainObject(raw.vaultMap) ? raw.vaultMap : {};
  const fromVaultMap = Array.isArray(vaultMap.keyRing) ? vaultMap.keyRing : [];
  const fromTop = Array.isArray(raw.keyRing) ? raw.keyRing : [];
  const entries: Record<string, unknown>[] = [
    ...fromVaultMap.map((e) => (isPlainObject(e) ? e : {})),
    ...fromTop.map((e) => (isPlainObject(e) ? e : {})),
  ];
  if (entries.length === 0) {
    throw new Error("Keplr vault has no keyRing entries");
  }
  return entries.map((entry) => normalizeKeyRing(entry));
}

// ---------------------------------------------------------------------------
// Public API
// ---------------------------------------------------------------------------

/**
 * Parse a Keplr vault from any WalletInput form into a fully normalized
 * {@link KeplrVaultParams}. Throws if the input is not a valid Keplr vault.
 */
export function parseKeplrVault(input: WalletInput): KeplrVaultParams {
  const text = inputToText(input);
  let raw: unknown;
  try {
    raw = JSON.parse(text);
  } catch {
    throw new Error("Keplr vault is not valid JSON");
  }
  if (!isPlainObject(raw)) {
    throw new Error("Keplr vault JSON must be an object");
  }

  const userPasswordSalt = hexToBuffer(
    requireHex(raw, "userPasswordSalt", "userPasswordSalt")
  );
  const userPasswordMac = hexToBuffer(
    requireHex(raw, "userPasswordMac", "userPasswordMac")
  );
  const passwordCipher = hexToBuffer(
    requireHex(raw, "passwordCipher", "passwordCipher")
  );
  const aesCounterSalt = hexToBuffer(
    requireHex(raw, "aesCounterSalt", "aesCounterSalt")
  );
  const aesCounterCipher = hexToBuffer(
    requireHex(raw, "aesCounterCipher", "aesCounterCipher")
  );
  const keyRings = collectKeyRings(raw);

  // `raw` is safe to expose: it contains only non-sensitive structural data
  // (salts/ciphers are opaque hex; the sensitive payload stays encrypted).
  return {
    userPasswordSalt,
    userPasswordMac,
    passwordCipher,
    aesCounterSalt,
    aesCounterCipher,
    keyRings,
    raw,
  };
}
