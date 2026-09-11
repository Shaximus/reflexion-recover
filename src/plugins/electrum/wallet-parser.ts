// Electrum wallet JSON parser + scheme detection (guide §6.3).
//
// An Electrum wallet is a JSON file (default `~/.electrum/wallets/default_wallet`).
// Its shape varies across versions, so this module DETECTS which scheme a given
// JSON is and normalizes it into the fields the KDF chain consumes. The KDF
// itself (verify/decrypt) is only fully implemented for the MODERN scheme; the
// older schemes are detected and reported so a caller can route them to the
// hashcat `-m 16600` GPU fast-path instead of a silent failure.
//
// Schemes (guide §6.3):
//   modern (4.0+):  { "wallet_type":..., "crypto": { "type":"pbkdf2_pbhmac_sha512",
//                 "iterations":1024, "salt":"<hex>", "c":"<hex>", "iv":"<hex>",
//                 "mac":"<hex>" } }
//   keystore (2.8–3.x): { "keystore": { "xprv_encrypted":"...", "crypto":{...} } }
//   legacy (pre-2.8): { "encseed":"<hex>", "seed_version":1, "hmac_seed":"<hex>" }
//
// OFFLINE ONLY. No network access, no wallet logic beyond parsing.

import { readFileSync } from "node:fs";
import type { WalletInput } from "../../types/wallet.js";

/** Which Electrum encryption scheme the JSON uses. */
export type ElectrumScheme = "modern" | "keystore" | "legacy" | "unknown";

/**
 * Fully normalized Electrum wallet parameters. Modern fields are Buffers; older
 * scheme markers are kept as raw hex strings for detection/reporting only.
 */
export interface ElectrumWalletParams {
  scheme: ElectrumScheme;
  // -- Modern crypto{} fields (Buffers). Null when scheme !== "modern". --
  salt: Buffer | null;
  iterations: number;
  cipher: Buffer | null;
  iv: Buffer | null;
  mac: Buffer | null;
  cryptoType: string | null;
  // -- Older-scheme markers (for detection / documentation). --
  encseed: string | null;
  hmacSeed: string | null;
  xprvEncrypted: string | null;
  // -- Non-sensitive structural fields (safe to report). --
  walletType: string | null;
  keystoreType: string | null;
  raw: Record<string, unknown>;
}

// ---------------------------------------------------------------------------
// Input handling
// ---------------------------------------------------------------------------

/** Extract raw JSON text from any WalletInput form. Offline only. */
function inputToText(input: WalletInput): string {
  if (input.kind === "text") return input.text;
  if (input.kind === "buffer") return input.data.toString("utf8");
  if (input.kind === "path") return readFileSync(input.path, "utf8");
  // The union is exhausted above; only reachable for malformed input.
  throw new Error("Unsupported WalletInput kind");
}

function isPlainObject(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

/** Decode a hex string to a Buffer. Throws on odd-length / non-hex input. */
function hexToBuffer(hex: string): Buffer {
  return Buffer.from(hex, "hex");
}

// ---------------------------------------------------------------------------
// Scheme detection
// ---------------------------------------------------------------------------

/**
 * Detect which Electrum scheme a parsed JSON object uses, in priority order.
 * `modern` (a top-level `crypto` with `c`/`mac`/`salt`) wins, then `keystore`,
 * then `legacy`. A JSON that has `wallet_type` but none of the encrypted blobs
 * is still Electrum but of an unrecognized scheme ("unknown").
 */
export function detectScheme(raw: Record<string, unknown>): ElectrumScheme {
  // Modern 4.0+: a `crypto` object carrying the AES ciphertext + MAC + salt.
  const crypto = isPlainObject(raw.crypto) ? raw.crypto : null;
  if (
    crypto &&
    typeof crypto.c === "string" &&
    typeof crypto.mac === "string" &&
    typeof crypto.salt === "string"
  ) {
    return "modern";
  }

  // 2.8–3.x: a `keystore` with an encrypted xprv (and/or a `crypto` block).
  const keystore = isPlainObject(raw.keystore) ? raw.keystore : null;
  if (keystore && (typeof keystore.xprv_encrypted === "string" ||
    isPlainObject(keystore.crypto))) {
    return "keystore";
  }

  // Pre-2.8: a top-level `encseed` (AES-CBC + PBKDF2) with `hmac_seed`.
  if (typeof raw.encseed === "string") {
    return "legacy";
  }

  // Has the Electrum `wallet_type` marker but no recognized encrypted blob.
  if (typeof raw.wallet_type === "string") {
    return "unknown";
  }

  return "unknown";
}

// ---------------------------------------------------------------------------
// Normalization
// ---------------------------------------------------------------------------

/** Normalize the modern `crypto` blob into Buffers. Throws if malformed. */
function normalizeModernCrypto(
  crypto: Record<string, unknown>
): {
  salt: Buffer;
  iterations: number;
  cipher: Buffer;
  iv: Buffer;
  mac: Buffer;
  cryptoType: string;
} {
  const iterations = typeof crypto.iterations === "number" ? crypto.iterations : NaN;
  if (!Number.isFinite(iterations) || iterations <= 0) {
    throw new Error("Electrum crypto.iterations is missing or invalid");
  }
  const salt = hexToBuffer(typeof crypto.salt === "string" ? crypto.salt : "");
  const cipher = hexToBuffer(typeof crypto.c === "string" ? crypto.c : "");
  const iv = hexToBuffer(typeof crypto.iv === "string" ? crypto.iv : "");
  const mac = hexToBuffer(typeof crypto.mac === "string" ? crypto.mac : "");
  const cryptoType = typeof crypto.type === "string" ? crypto.type : null;
  if (salt.length === 0 || cipher.length === 0 || iv.length === 0 || mac.length === 0) {
    throw new Error("Electrum modern crypto blob has an empty field");
  }
  return { salt, iterations, cipher, iv, mac, cryptoType: cryptoType ?? "pbkdf2_pbhmac_sha512" };
}

/** Read an older-scheme marker (hex string), or null. */
function firstString(...values: unknown[]): string | null {
  for (const v of values) {
    if (typeof v === "string" && v.length > 0) return v;
  }
  return null;
}

// ---------------------------------------------------------------------------
// Public API
// ---------------------------------------------------------------------------

/**
 * Parse an Electrum wallet JSON from any WalletInput form into normalized
 * {@link ElectrumWalletParams}. Detects the scheme; for the modern scheme it
 * decodes all Buffers, for older schemes it records the markers so the caller
 * can route them to the hashcat fast-path. Throws if the input is not valid
 * Electrum JSON.
 */
export function parseElectrumWallet(input: WalletInput): ElectrumWalletParams {
  const text = inputToText(input);
  let raw: unknown;
  try {
    raw = JSON.parse(text);
  } catch {
    throw new Error("Electrum wallet is not valid JSON");
  }
  if (!isPlainObject(raw)) {
    throw new Error("Electrum wallet JSON must be an object");
  }

  const scheme = detectScheme(raw);

  const base: ElectrumWalletParams = {
    scheme,
    salt: null,
    iterations: 0,
    cipher: null,
    iv: null,
    mac: null,
    cryptoType: null,
    encseed: firstString(raw.encseed),
    hmacSeed: firstString(raw.hmac_seed),
    xprvEncrypted: null,
    walletType: firstString(raw.wallet_type),
    keystoreType: isPlainObject(raw.keystore) ? firstString(raw.keystore.type) : null,
    raw,
  };

  if (scheme === "modern") {
    const crypto = raw.crypto as Record<string, unknown>;
    const normalized = normalizeModernCrypto(crypto);
    base.salt = normalized.salt;
    base.iterations = normalized.iterations;
    base.cipher = normalized.cipher;
    base.iv = normalized.iv;
    base.mac = normalized.mac;
    base.cryptoType = normalized.cryptoType;
  } else if (scheme === "keystore") {
    const keystore = raw.keystore as Record<string, unknown>;
    base.xprvEncrypted =
      typeof keystore.xprv_encrypted === "string" ? keystore.xprv_encrypted : null;
  }

  return base;
}
