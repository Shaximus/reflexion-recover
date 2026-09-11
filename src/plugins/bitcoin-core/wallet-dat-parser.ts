// Bitcoin Core wallet.dat parser.
//
// A Bitcoin Core wallet stores its key material in `~/.bitcoin/wallets/*/wallet.dat`.
// Two on-disk formats exist:
//   - BerkeleyDB 4.8  (magic \x00\x05\x31\x16)  — older / most common
//   - SQLite          (magic "SQLite format 3") — newer (2023+)
//
// The interesting record is the `mkey` (encrypted MASTER KEY). Modern (2020+)
// wallets store it as a JSON record embedded in the DB. This module extracts
// that JSON from any of the three input shapes and normalizes it into typed
// Buffers the KDF chain consumes.
//
// BerkeleyDB page parsing is complex; per the task this extractor is
// BEST-EFFORT — it scans the raw bytes for a JSON mkey block rather than
// decoding the full BDB page structure. The SQLite path and the JSON path are
// exact. No network access.

import { readFileSync } from "node:fs";
import { createRequire } from "node:module";
import type { WalletInput } from "../../types/wallet.js";
import type { MkeyRecord } from "./kdf.js";

// ---------------------------------------------------------------------------
// Input resolution
// ---------------------------------------------------------------------------

/** Extract raw bytes from any WalletInput form. Offline only. */
function inputToBuffer(input: WalletInput): Buffer {
  if (input.kind === "buffer") return input.data;
  if (input.kind === "text") return Buffer.from(input.text, "utf8");
  if (input.kind === "path") {
    try {
      return readFileSync(input.path);
    } catch {
      // Fall through: the caller handles a missing/unreadable path.
    }
  }
  throw new Error("Unsupported WalletInput kind");
}

/** Try to read a path to a Buffer, or null if the path cannot be read. */
function readPathOrNull(path: string): Buffer | null {
  try {
    return readFileSync(path);
  } catch {
    return null;
  }
}

// ---------------------------------------------------------------------------
// Field decoding
// ---------------------------------------------------------------------------

/**
 * Decode a stored byte field. Bitcoin Core stores the salt fields as hex and
 * the key/checksum fields as base64; older layouts store everything as hex.
 * A value that is pure hex with an even length is decoded as hex; otherwise it
 * is decoded as base64. Throws on empty / undecodable input.
 */
export function decodeBytesField(s: string): Buffer {
  const t = s.trim();
  if (t.length === 0) throw new Error("Empty byte field");
  if (/^[0-9a-fA-F]+$/.test(t) && t.length % 2 === 0) {
    return Buffer.from(t, "hex");
  }
  return Buffer.from(t, "base64");
}

function isPlainObject(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

// ---------------------------------------------------------------------------
// mkey normalization
// ---------------------------------------------------------------------------

/**
 * Normalize a raw JSON object into an {@link MkeyRecord}. Throws if the object
 * does not carry the fields an mkey must have.
 */
export function mkeyFromJson(json: Record<string, unknown>): MkeyRecord {
  if (typeof json.nDeriveIterations !== "number" || json.nDeriveIterations <= 0) {
    throw new Error("mkey record missing or invalid nDeriveIterations");
  }
  if (typeof json.strEncryptionKey !== "string" || json.strEncryptionKey.length === 0) {
    throw new Error("mkey record missing strEncryptionKey");
  }
  if (typeof json.strEncryptionSalt !== "string" || json.strEncryptionSalt.length === 0) {
    throw new Error("mkey record missing strEncryptionSalt");
  }
  if (typeof json.strMasterkeySalt !== "string" || json.strMasterkeySalt.length === 0) {
    throw new Error("mkey record missing strMasterkeySalt");
  }
  if (typeof json.strMasterkeyChecksum !== "string" || json.strMasterkeyChecksum.length === 0) {
    throw new Error("mkey record missing strMasterkeyChecksum");
  }

  const strEncryptSetting =
    typeof json.strEncryptSetting === "string" ? json.strEncryptSetting : "AES_256";

  return {
    strEncryptSetting,
    nDeriveIterations: json.nDeriveIterations,
    encryptionSalt: decodeBytesField(json.strEncryptionSalt),
    encryptionKey: decodeBytesField(json.strEncryptionKey),
    masterKeySalt: decodeBytesField(json.strMasterkeySalt),
    masterKeyChecksum: decodeBytesField(json.strMasterkeyChecksum),
    raw: json,
  };
}

/** True if a JSON object looks like a Bitcoin Core mkey record. */
function looksLikeMkey(json: Record<string, unknown>): boolean {
  return (
    typeof json.nDeriveIterations === "number" &&
    typeof json.strEncryptionKey === "string"
  );
}

// ---------------------------------------------------------------------------
// ckey normalization
// ---------------------------------------------------------------------------

export interface CkeyRecord {
  encryptedKey: Buffer;
  iv: Buffer;
  strEncryptSetting: string;
  raw: Record<string, unknown>;
}

/** Normalize a raw ckey JSON object into a {@link CkeyRecord}, or null. */
function ckeyFromJson(json: Record<string, unknown>): CkeyRecord | null {
  if (typeof json.strEncryptionKey !== "string" || json.strEncryptionKey.length === 0) {
    return null;
  }
  const iv =
    typeof json.strEncryptionIV === "string"
      ? decodeBytesField(json.strEncryptionIV)
      : Buffer.alloc(16, 0x00);
  return {
    encryptedKey: decodeBytesField(json.strEncryptionKey),
    iv,
    strEncryptSetting:
      typeof json.strEncryptSetting === "string" ? json.strEncryptSetting : "AES_256",
    raw: json,
  };
}

// ---------------------------------------------------------------------------
// JSON extraction
// ---------------------------------------------------------------------------

/**
 * From a parsed JSON object, locate the mkey record and any ckey records.
 * Supports three layouts:
 *   - a bare mkey record (the synthetic fixture)
 *   - a wrapper with `.mkey` (and optional `.ckey` / `.ckey[]`)
 *   - a wrapper where the mkey sits under a `.record` / `.value` string
 */
function extractFromJson(
  json: Record<string, unknown>
): { mkey: MkeyRecord; ckeys: CkeyRecord[] } {
  // Layout 1: explicit `.mkey` field.
  if (isPlainObject(json.mkey)) {
    const ckeys: CkeyRecord[] = [];
    const collectCkey = (v: unknown): void => {
      if (isPlainObject(v)) {
        const c = ckeyFromJson(v);
        if (c) ckeys.push(c);
      } else if (Array.isArray(v)) {
        for (const item of v) {
          const c = isPlainObject(item) ? ckeyFromJson(item) : null;
          if (c) ckeys.push(c);
        }
      }
    };
    collectCkey(json.ckey);
    if (Array.isArray(json.ckeyList)) collectCkey(json.ckeyList);
    return { mkey: mkeyFromJson(json.mkey), ckeys };
  }

  // Layout 2: the object itself IS the mkey record (the synthetic fixture).
  if (looksLikeMkey(json)) {
    const ckeys: CkeyRecord[] = [];
    if (isPlainObject(json.ckey)) {
      const c = ckeyFromJson(json.ckey);
      if (c) ckeys.push(c);
    }
    if (Array.isArray(json.ckeyList)) {
      for (const item of json.ckeyList) {
        const c = isPlainObject(item) ? ckeyFromJson(item) : null;
        if (c) ckeys.push(c);
      }
    }
    return { mkey: mkeyFromJson(json), ckeys };
  }

  throw new Error("No mkey record found in JSON");
}

// ---------------------------------------------------------------------------
// Format detection + extraction
// ---------------------------------------------------------------------------

export interface BitcoinCoreWallet {
  /** The DB format the extractor recognized. */
  dbFormat: "json" | "sqlite" | "berkeleydb" | "unknown";
  /** The extracted mkey (master-key) record. */
  mkey: MkeyRecord;
  /** Any extracted ckey (individual key) records. */
  ckeys: CkeyRecord[];
  /** The raw mkey JSON (non-sensitive structural data). */
  raw: Record<string, unknown>;
}

const BERKELEYDB_MAGIC = Buffer.from([0x00, 0x05, 0x31, 0x16]);

/** True if the buffer starts with the BerkeleyDB 4.8 magic. */
export function isBerkeleyDb(bytes: Buffer): boolean {
  return bytes.length >= 4 && bytes.subarray(0, 4).equals(BERKELEYDB_MAGIC);
}

/** True if the buffer starts with the SQLite magic. */
export function isSqlite(bytes: Buffer): boolean {
  return bytes.length >= 16 && bytes.subarray(0, 15).toString("ascii") === "SQLite format 3";
}

/**
 * Scan a raw buffer (best-effort, for BerkeleyDB) for a JSON mkey block.
 * BDB stores the record value inline; we look for a JSON object containing
 * `strEncryptSetting` / `nDeriveIterations` and parse it. Returns null if
 * none is found. This is intentionally tolerant, not a full BDB decoder.
 */
export function scanBerkeleyDb(bytes: Buffer): BitcoinCoreWallet | null {
  // The record JSON may be UTF-8 or Latin-1; scan the Latin-1 view so every
  // byte maps to one char and brace-matching is byte-accurate.
  const text = bytes.toString("latin1");
  const idx = text.indexOf("strEncryptSetting");
  const anchor = idx >= 0 ? idx : text.indexOf("nDeriveIterations");
  if (anchor < 0) return null;

  // Walk back to the opening brace and forward to the matching close brace.
  let start = anchor;
  while (start > 0 && text[start] !== "{") start--;
  if (text[start] !== "{") return null;

  let depth = 0;
  let end = -1;
  for (let i = start; i < text.length; i++) {
    const ch = text[i];
    if (ch === "{") depth++;
    else if (ch === "}") {
      depth--;
      if (depth === 0) {
        end = i;
        break;
      }
    }
  }
  if (end < 0) return null;

  const block = text.slice(start, end + 1);
  let json: Record<string, unknown>;
  try {
    json = JSON.parse(block);
  } catch {
    return null;
  }
  try {
    const { mkey, ckeys } = extractFromJson(json);
    return { dbFormat: "berkeleydb", mkey, ckeys, raw: mkey.raw };
  } catch {
    return null;
  }
}

/**
 * Read the mkey (and any ckey) record out of a SQLite wallet.dat using
 * better-sqlite3. Best-effort: the exact table/column layout varies by
 * Bitcoin Core version, so we scan every table for a JSON value that parses
 * as an mkey record.
 */
/** Minimal structural type of the better-sqlite3 Database we use. */
interface SqliteDb {
  prepare(sql: string): { all(...args: unknown[]): unknown[] };
  close(): void;
}
type SqliteConstructor = new (
  path: string,
  opts: { readonly?: boolean }
) => SqliteDb;

export function readSqlite(path: string): BitcoinCoreWallet | null {
  // better-sqlite3 is a CJS native module; load it via createRequire so this
  // ESM (NodeNext) module can use it. Only load when a SQLite file is present.
  const require = createRequire(import.meta.url);
  let Database: SqliteConstructor;
  try {
    Database = require("better-sqlite3") as SqliteConstructor;
  } catch {
    return null;
  }

  let db: any;
  try {
    db = new Database(path, { readonly: true });
  } catch {
    return null;
  }

  try {
    const tables = db
      .prepare("SELECT name FROM sqlite_master WHERE type = 'table'")
      .all() as Array<{ name: string }>;

    for (const table of tables) {
      let rows: Array<Record<string, unknown>>;
      try {
        rows = db.prepare(`SELECT * FROM "${table.name}"`).all() as Array<
          Record<string, unknown>
        >;
      } catch {
        continue;
      }
      for (const row of rows) {
        const json = tryExtractMkeyJson(row);
        if (json) {
          const { mkey, ckeys } = extractFromJson(json);
          return { dbFormat: "sqlite", mkey, ckeys, raw: mkey.raw };
        }
      }
    }
  } finally {
    db.close();
  }
  return null;
}

/**
 * Inspect a SQLite row for a JSON string value that parses to an mkey record.
 * Returns the parsed object, or null.
 */
function tryExtractMkeyJson(row: Record<string, unknown>): Record<string, unknown> | null {
  for (const value of Object.values(row)) {
    if (typeof value === "string") {
      try {
        const parsed: unknown = JSON.parse(value);
        if (isPlainObject(parsed) && (parsed.mkey !== undefined || looksLikeMkey(parsed))) {
          return parsed;
        }
      } catch {
        /* not JSON, skip */
      }
    }
  }
  return null;
}

// ---------------------------------------------------------------------------
// Public API
// ---------------------------------------------------------------------------

/**
 * Parse a Bitcoin Core wallet.dat (or an extracted mkey JSON) from any
 * WalletInput form. Recognizes JSON (text/buffer), SQLite, and (best-effort)
 * BerkeleyDB. Throws if no mkey record can be extracted.
 */
export function parseBitcoinCoreWallet(input: WalletInput): BitcoinCoreWallet {
  let bytes: Buffer;
  try {
    bytes = inputToBuffer(input);
  } catch {
    throw new Error("Could not read wallet input");
  }

  // A path input may be a SQLite/BDB file; read it fresh for binary inspection.
  const pathBytes =
    input.kind === "path" ? readPathOrNull(input.path) ?? bytes : bytes;

  // 1. Try a clean JSON parse first (the synthetic fixture / an extracted mkey).
  const text = bytes.toString("utf8");
  if (isLikelyJson(text)) {
    try {
      const parsed: unknown = JSON.parse(text);
      if (isPlainObject(parsed)) {
        try {
          const { mkey, ckeys } = extractFromJson(parsed);
          return { dbFormat: "json", mkey, ckeys, raw: mkey.raw };
        } catch {
          /* fall through to binary scanning */
        }
      }
    } catch {
      /* not valid JSON; fall through */
    }
  }

  // 2. SQLite: only for a real file path (better-sqlite3 needs a path).
  if (isSqlite(pathBytes) && input.kind === "path") {
    const sqlite = readSqlite(input.path);
    if (sqlite) return sqlite;
  }

  // 3. BerkeleyDB (best-effort scan) OR any binary that embeds a JSON mkey.
  const scanned = scanBerkeleyDb(pathBytes);
  if (scanned) return scanned;

  throw new Error(
    "Could not extract an mkey record from the input; " +
      "provide a wallet.dat, an SQLite wallet, or a JSON mkey record."
  );
}

/**
 * Heuristic: does this UTF-8 text look like it could be JSON? Avoids feeding
 * a binary BerkeleyDB file into JSON.parse (which would just throw anyway,
 * but this keeps the path clean for mixed inputs).
 */
function isLikelyJson(text: string): boolean {
  const trimmed = text.trimStart();
  return trimmed.startsWith("{") || trimmed.startsWith("[");
}
