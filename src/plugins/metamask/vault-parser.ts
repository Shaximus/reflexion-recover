// Metamask vault parser (guide §6.4).
//
// A MetaMask wallet stores its encrypted vault in the Chrome/LevelDB record
// `KeyringController` (under `Local Extension Settings/<extension-id>/`). That
// record's value is a JSON string. Two on-disk shapes exist across versions:
//
//   modern (obsidian `crypto`):
//     {
//       "id": "...", "version": 3,
//       "crypto": {
//         "cipherText": "<hex>",          // AES-256-GCM ciphertext (without tag)
//         "cipher":     "aes-256-gcm",
//         "iv":         "<hex>",
//         "kdf":        "pbkdf2",
//         "kdfparams":  { "prf": "hmac-sha256", "dklen": 32,
//                         "salt": "<hex>", "c": 600000 },
//         "mac":        "<hex>",         // the 16-byte GCM auth tag (the MAC)
//         "version":    3
//       }
//     }
//
//   legacy (obsidian `data`):
//     {
//       "id": "...", "version": 3,
//       "data": {
//         "data": "<hex>", "iv": "<hex>", "salt": "<hex>",
//         "cipherlib": "crypto", "ciphername": "aes",
//         "iterations": 600000
//       }
//     }
//
// This module normalizes either shape (and a bare block) into a common
// {@link MetaMaskCryptoParams} the KDF chain consumes. It accepts the raw vault
// JSON directly (text / buffer) and — for a real Chrome LevelDB directory — a
// best-effort read via `classic-level` (see {@link readVaultFromLevelDb}).
//
// OFFLINE ONLY. No network access, no wallet logic beyond parsing.

import { readFileSync } from "node:fs";
import { createRequire } from "node:module";
import type { WalletInput } from "../../types/wallet.js";
import { METAMASK_DEFAULT_ITERATIONS } from "./kdf.js";

/**
 * Fully normalized MetaMask vault parameters. Sensitive fields are Buffers so
 * the KDF chain can use them without re-decoding. `mac` is the GCM auth tag;
 * `cipher` is the ciphertext WITHOUT the tag.
 */
export interface MetaMaskCryptoParams {
  salt: Buffer;
  iv: Buffer;
  cipher: Buffer;
  mac: Buffer;
  kdf: string;
  iterations: number;
  dklen: number;
  version: number;
  cipherName: string;
  /** Which on-disk shape the vault came from. */
  shape: "crypto" | "data";
  /** The raw parsed vault JSON (non-sensitive structural data only). */
  raw: Record<string, unknown>;
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

function isPlainObject(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

/** Decode a hex string to a Buffer. Returns an empty buffer on bad input. */
function hexToBuffer(hex: string): Buffer {
  if (hex.length === 0) return Buffer.alloc(0);
  try {
    return Buffer.from(hex, "hex");
  } catch {
    return Buffer.alloc(0);
  }
}

/** Extract the raw JSON text from any WalletInput form. Offline only. */
function inputToText(input: WalletInput): string {
  if (input.kind === "text") return input.text;
  if (input.kind === "buffer") return input.data.toString("utf8");
  if (input.kind === "path") {
    try {
      // A path may be an extracted vault file (JSON) or a LevelDB directory.
      return readFileSync(input.path, "utf8");
    } catch {
      // readFileSync throws for a directory. Direct the caller to the async
      // LevelDB reader; parse() itself stays synchronous.
      throw new Error(
        `Metamask parse(path) could not read "${input.path}" as a file. ` +
          `A Chrome LevelDB directory must be read with the async ` +
          `readVaultFromLevelDb() helper, or the "KeyringController" value ` +
          `extracted first and passed as text/buffer.`
      );
    }
  }
  throw new Error("Unsupported WalletInput kind");
}

// ---------------------------------------------------------------------------
// Shape normalization
// ---------------------------------------------------------------------------

/** Normalize an obsidian `crypto` block (GCM + mac tag) into common params. */
function normalizeCrypto(
  block: Record<string, unknown>,
  raw: Record<string, unknown>
): MetaMaskCryptoParams {
  const kdfparams = isPlainObject(block.kdfparams) ? block.kdfparams : {};
  const salt = hexToBuffer(
    typeof kdfparams.salt === "string"
      ? (kdfparams.salt as string)
      : typeof block.salt === "string"
        ? (block.salt as string)
        : ""
  );
  const iterations =
    typeof kdfparams.c === "number"
      ? kdfparams.c
      : typeof block.iterations === "number"
        ? (block.iterations as number)
        : METAMASK_DEFAULT_ITERATIONS;
  const dklen = typeof kdfparams.dklen === "number" ? kdfparams.dklen : 32;
  const cipherName = typeof block.cipher === "string" ? block.cipher : "aes-256-gcm";
  const version = typeof block.version === "number" ? block.version : 3;
  const kdf = typeof block.kdf === "string" ? block.kdf : "pbkdf2";
  const cipher = hexToBuffer(
    typeof block.cipherText === "string"
      ? (block.cipherText as string)
      : typeof block.ciphertext === "string"
        ? (block.ciphertext as string)
        : ""
  );
  const iv = hexToBuffer(typeof block.iv === "string" ? (block.iv as string) : "");
  const mac = hexToBuffer(typeof block.mac === "string" ? (block.mac as string) : "");

  if (salt.length === 0 || cipher.length === 0 || iv.length === 0 || mac.length === 0) {
    throw new Error(
      "Metamask crypto{} block has an empty salt/iv/cipherText/mac; " +
        "a GCM vault must carry its auth tag (mac)."
    );
  }
  return {
    salt,
    iv,
    cipher,
    mac,
    kdf,
    iterations,
    dklen,
    version,
    cipherName,
    shape: "crypto",
    raw,
  };
}

/** Normalize an obsidian `data` block into common params. */
function normalizeData(
  block: Record<string, unknown>,
  raw: Record<string, unknown>
): MetaMaskCryptoParams {
  const salt = hexToBuffer(typeof block.salt === "string" ? (block.salt as string) : "");
  const iterations =
    typeof block.iterations === "number"
      ? block.iterations
      : METAMASK_DEFAULT_ITERATIONS;
  const cipherName =
    typeof block.ciphername === "string" ? block.ciphername : "aes-256-gcm";
  const version = typeof block.version === "number" ? block.version : 3;
  const cipher = hexToBuffer(
    typeof block.data === "string"
      ? (block.data as string)
      : typeof block.cipherText === "string"
        ? (block.cipherText as string)
        : ""
  );
  const iv = hexToBuffer(typeof block.iv === "string" ? (block.iv as string) : "");
  // The `data` shape may or may not carry a mac/tag. GCM needs it; a missing
  // tag yields a 16-byte zero buffer so verify() reports found:false cleanly
  // rather than throwing at parse time.
  const mac = hexToBuffer(typeof block.mac === "string" ? (block.mac as string) : "");

  if (salt.length === 0 || cipher.length === 0 || iv.length === 0) {
    throw new Error("Metamask data{} block has an empty salt/iv/data field");
  }
  return {
    salt,
    iv,
    cipher,
    mac: mac.length === 0 ? Buffer.alloc(16) : mac,
    kdf: "pbkdf2",
    iterations,
    dklen: 32,
    version,
    cipherName,
    shape: "data",
    raw,
  };
}

/** Pick the `crypto` / `data` block out of a parsed vault JSON object. */
function locateBlock(
  raw: Record<string, unknown>
): { block: Record<string, unknown>; shape: "crypto" | "data" } {
  // Wrapper A: a `crypto` object (modern obsidian).
  if (isPlainObject(raw.crypto)) {
    return { block: raw.crypto, shape: "crypto" };
  }
  // Wrapper B: a `data` object (legacy obsidian).
  if (isPlainObject(raw.data)) {
    return { block: raw.data, shape: "data" };
  }
  // Bare block C: the JSON itself is the crypto block.
  if (typeof raw.cipherText === "string" || typeof raw.ciphertext === "string") {
    return { block: raw, shape: "crypto" };
  }
  // Bare block D: the JSON itself is a data block.
  if (typeof raw.data === "string" && typeof raw.salt === "string") {
    return { block: raw, shape: "data" };
  }
  throw new Error(
    "Metamask vault JSON has neither a crypto{} nor a data{} block"
  );
}

// ---------------------------------------------------------------------------
// Public API
// ---------------------------------------------------------------------------

/**
 * Parse a Metamask vault from any WalletInput form into a fully normalized
 * {@link MetaMaskCryptoParams}. Accepts the raw vault JSON directly
 * (text / buffer / a file path) and normalizes both the `crypto` and `data`
 * on-disk shapes. Throws if the input is not a valid Metamask vault.
 */
export function parseMetaMaskVault(input: WalletInput): MetaMaskCryptoParams {
  const text = inputToText(input);
  let raw: unknown;
  try {
    raw = JSON.parse(text);
  } catch {
    throw new Error("Metamask vault is not valid JSON");
  }
  if (!isPlainObject(raw)) {
    throw new Error("Metamask vault JSON must be an object");
  }
  const { block, shape } = locateBlock(raw);
  return shape === "crypto"
    ? normalizeCrypto(block, raw)
    : normalizeData(block, raw);
}

/**
 * Async helper: read the `KeyringController` value from a real Chrome
 * LevelDB directory via `classic-level` and normalize it. Best-effort — a
 * Chrome-locked or non-LevelDB path returns an error the caller can surface.
 * (parse() is synchronous and therefore cannot do this; use this for a dir.)
 */
export async function readVaultFromLevelDb(
  path: string
): Promise<MetaMaskCryptoParams> {
  const require = createRequire(import.meta.url);
  let ClassicLevel: new (location: string) => LevelDbLike;
  try {
    ClassicLevel = require("classic-level");
  } catch {
    throw new Error(
      "classic-level is required to read a Chrome LevelDB directory; " +
        "extract the KeyringController value instead"
    );
  }
  const db = new ClassicLevel(path);
  try {
    try {
      await db.open();
    } catch {
      // The DB may be locked by Chrome; still try to read (classic-level may
      // open a locked store read-only, or may not — handled by the get below).
    }
    let value: unknown;
    try {
      value = await db.get("KeyringController");
    } catch {
      throw new Error(`Metamask LevelDB has no "KeyringController" record: ${path}`);
    }
    const text = Buffer.isBuffer(value) ? value.toString("utf8") : String(value);
    return parseMetaMaskVault({ kind: "text", text });
  } finally {
    await db.close().catch(() => {
      /* ignore close errors */
    });
  }
}

/** Minimal structural type of the classic-level DB we use. */
interface LevelDbLike {
  open(): Promise<void>;
  get(key: string): Promise<string | Buffer>;
  close(): Promise<void>;
}
