// Eternl (Cardano) vault parser.
//
// CRYPTO SCHEME — pinned from hashcat's mode 37700 ("Cardano Eternl Wallet
// (PBKDF2-HMAC-SHA512, ChaCha20)"), src/modules/module_37700.c +
// tools/test_modules/m37700.py:
//
//   key = PBKDF2-HMAC-SHA512(password, salt[32], iterations=210012, dklen=32)
//   plaintext = ChaCha20-Poly1305-decrypt(key, nonce[12], ciphertext, tag[16])
//
//   hashcat line: ETERNL:<salt hex 64>:... — one contiguous hex body:
//   "ETERNL:" + salt(64 hex) + nonce(24 hex) + tag(32 hex) + ct(330 hex).
//
// CONTAINER — the Eternl extension repo is not publicly searchable, so the
// real vault's field names could not be pinned this sprint (R1 said the same:
// "Need one real Eternl export/root-key sample to pin field layout"). This
// parser therefore accepts the documented synthetic layout with tolerant
// field aliases; a real export only needs its fields mapped here. Accepted
// shapes (all values hex unless noted; base64 also accepted for the ct):
//
//   {
//     "salt":  "<hex 32B>",            // PBKDF2 salt
//     "nonce": "<hex 12B>",             // ChaCha20-Poly1305 nonce
//     "tag":   "<hex 16B>",             // Poly1305 tag (aliases: authTag, mac)
//     "encrypted": "<hex>",             // root-key ciphertext (aliases: cipherText, ct)
//     "iterations"?: 210012            // override the pinned iteration count
//   }
//
// The decrypted plaintext is the wallet's ROOT KEY material (the brief's
// scope: emit it; CIP-1852 address regeneration is a TODO). No network access.

import { readFileSync } from "node:fs";
import type { WalletInput } from "../../types/wallet.js";

/** Pinned PBKDF2-HMAC-SHA512 iteration count (hashcat m37700 ITER_V2). */
export const ETERNL_ITERATIONS = 210012;

/** Parsed Eternl vault parameters. */
export interface EternlVaultParams {
  salt: Buffer;
  nonce: Buffer;
  tag: Buffer;
  ciphertext: Buffer;
  iterations: number;
  /** Original JSON minus secret values (structural reference for reports). */
  raw: Record<string, unknown>;
}

function inputToText(input: WalletInput): string {
  if (input.kind === "text") return input.text;
  if (input.kind === "buffer") return input.data.toString("utf8");
  if (input.kind === "path") return readFileSync(input.path, "utf8");
  throw new Error("Unsupported WalletInput kind");
}

function isPlainObject(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

/** Decode a hex or base64 string to a Buffer; throws on empty input. */
function decodeField(value: unknown, label: string): Buffer {
  if (typeof value !== "string" || value.length === 0) {
    throw new Error(`Eternl vault missing or malformed field: ${label}`);
  }
  const trimmed = value.trim();
  if (/^[0-9a-fA-F]+$/.test(trimmed) && trimmed.length % 2 === 0) {
    return Buffer.from(trimmed, "hex");
  }
  return Buffer.from(trimmed, "base64");
}

/** First defined field among aliases. */
function pick(obj: Record<string, unknown>, ...keys: string[]): unknown {
  for (const key of keys) {
    if (obj[key] !== undefined && obj[key] !== null) return obj[key];
  }
  return undefined;
}

/**
 * Parse an Eternl vault from any WalletInput form. Throws when required
 * fields (salt / nonce / tag / ciphertext) are absent or malformed.
 */
export function parseEternlVault(input: WalletInput): EternlVaultParams {
  const text = inputToText(input);
  let raw: unknown;
  try {
    raw = JSON.parse(text);
  } catch {
    throw new Error("Eternl vault is not valid JSON");
  }
  if (!isPlainObject(raw)) {
    throw new Error("Eternl vault JSON must be an object");
  }

  const salt = decodeField(pick(raw, "salt"), "salt");
  const nonce = decodeField(pick(raw, "nonce"), "nonce");
  const tag = decodeField(pick(raw, "tag", "authTag", "mac"), "tag");
  const ciphertext = decodeField(pick(raw, "encrypted", "cipherText", "ct"), "encrypted");

  if (salt.length !== 32) {
    throw new Error(`Eternl salt must be 32 bytes (got ${salt.length})`);
  }
  if (nonce.length !== 12) {
    throw new Error(`Eternl nonce must be 12 bytes (got ${nonce.length})`);
  }
  if (tag.length !== 16) {
    throw new Error(`Eternl tag must be 16 bytes (got ${tag.length})`);
  }
  if (ciphertext.length === 0) {
    throw new Error("Eternl ciphertext is empty");
  }

  const iterationsRaw = raw.iterations;
  const iterations =
    typeof iterationsRaw === "number" && Number.isInteger(iterationsRaw) && iterationsRaw > 0
      ? iterationsRaw
      : ETERNL_ITERATIONS;

  return { salt, nonce, tag, ciphertext, iterations, raw };
}

/**
 * Format the hashcat m37700 hash line for these parameters:
 *   ETERNL:<salt hex><nonce hex><tag hex><ct hex>
 * Pinned from module_37700.c's ST_HASH + m37700.py's generator (contiguous
 * hex body, no separators after the signature colon).
 */
export function eternlHashcatLine(params: EternlVaultParams): string {
  return `ETERNL:${params.salt.toString("hex")}${params.nonce.toString("hex")}${params.tag.toString("hex")}${params.ciphertext.toString("hex")}`;
}