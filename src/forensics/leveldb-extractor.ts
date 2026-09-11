// LevelDB extractor — best-effort key→value recovery.
//
// OFFLINE ONLY. Two modes, chosen by what `path` is:
//   1. A real LevelDB *directory* (e.g. a Chrome `Local Extension Settings/<id>`
//      folder). We open it with `classic-level` (which natively handles the
//      on-disk format including Snappy) and enumerate every key→value pair.
//   2. A raw *file* / disk image (no directory to open). We fall back to a
//      best-effort byte scan: locate the wallet-relevant key prefixes, and try
//      to Snappy-decompress the value blocks that follow them.
//
// Both paths are defensive: any failure degrades to `source: "error"` with an
// empty pair list rather than throwing into the caller. The classic-level
// import is resolved lazily so the module loads even where it is unavailable.

import { createRequire } from "node:module";
import { readFile, stat } from "node:fs/promises";
import { snappyDecompressRaw } from "./snappy.js";

/** A recovered LevelDB key→value pair. */
export interface LevelDbPair {
  key: string;
  value: string;
}

/** The outcome of a best-effort LevelDB extraction. */
export interface LevelDbExtractResult {
  /** The path that was inspected. */
  path: string;
  /** How the pairs were recovered (or that recovery failed). */
  source: "classic-level" | "raw-scan" | "error";
  /** Recovered key→value pairs (best-effort; may be empty). */
  pairs: LevelDbPair[];
  /** Present when `source` is "error". */
  error?: string;
}

/** Options for an extraction run. */
export interface LevelDbOptions {
  /** Max value bytes to attempt Snappy decompress on in raw-scan mode. */
  maxFragment?: number;
}

// Key prefixes we care about for crypto-wallet material (guide §8).
const KEY_PREFIXES: string[] = [
  "vault/",
  "KeyringController",
  "userPasswordSalt",
  "data/",
];

/** Minimal structural type of the classic-level DB we drive. */
interface LevelDbLike {
  open(): Promise<void>;
  close(): Promise<void>;
  /** Enumerate key→value pairs; values come back as Buffers. */
  getAll(opts?: { asBuffer?: boolean }): Promise<Array<[string, Buffer | unknown]>>;
}

/**
 * Extract key→value pairs from a LevelDB directory or a raw image.
 *
 * @param path  a LevelDB directory (opened via classic-level) or a raw file.
 * @param opts  { maxFragment? }.
 */
export async function extractLevelDb(
  path: string,
  opts: LevelDbOptions = {}
): Promise<LevelDbExtractResult> {
  // Mode 1: a directory → open with classic-level.
  let isDir = false;
  try {
    isDir = (await stat(path)).isDirectory();
  } catch {
    // Missing/unknown path: fall through to the error return at the bottom.
  }

  if (isDir) {
    try {
      const pairs = await readViaClassicLevel(path);
      return { path, source: "classic-level", pairs };
    } catch (err) {
      // classic-level could not open it (locked / not a LevelDB dir). Fall
      // through to the raw-scan best-effort path below.
      try {
        const buf = await readFile(path);
        return { path, source: "raw-scan", pairs: rawScan(buf, opts.maxFragment) };
      } catch {
        return {
          path,
          source: "error",
          pairs: [],
          error: (err as Error).message,
        };
      }
    }
  }

  // Mode 2: a file / raw image → best-effort byte scan.
  try {
    const buf = await readFile(path);
    return { path, source: "raw-scan", pairs: rawScan(buf, opts.maxFragment) };
  } catch (err) {
    return { path, source: "error", pairs: [], error: (err as Error).message };
  }
}

/** Open a LevelDB directory with classic-level and enumerate key→value pairs. */
async function readViaClassicLevel(dir: string): Promise<LevelDbPair[]> {
  const require = createRequire(import.meta.url);
  // classic-level is a CJS module; resolve it lazily so a missing dep does not
  // break importing this module.
  const ClassicLevel = require("classic-level") as new (location: string) => LevelDbLike;
  const db = new ClassicLevel(dir);
  try {
    await db.open();
  } catch {
    // A lock (e.g. Chrome holding the DB) may block open; try getAll anyway.
  }
  try {
    const entries = await db.getAll({ asBuffer: true });
    const pairs: LevelDbPair[] = [];
    for (const [key, value] of entries) {
      const text =
        typeof value === "string"
          ? value
          : Buffer.isBuffer(value)
            ? value.toString("utf8")
            : String(value);
      pairs.push({ key, value: text });
    }
    return pairs;
  } finally {
    await db.close().catch(() => {
      /* ignore close errors */
    });
  }
}

/**
 * Best-effort byte scan of a raw image for wallet key prefixes. For each hit we
 * try to Snappy-decompress the bytes that follow the key; if that fails we fall
 * back to a raw window. Returns nothing (empty) when a prefix is not present.
 */
function rawScan(buf: Buffer, maxFragment?: number): LevelDbPair[] {
  const pairs: LevelDbPair[] = [];
  const cap = maxFragment ?? 64 << 10;

  for (const prefix of KEY_PREFIXES) {
    let idx = buf.indexOf(prefix);
    while (idx !== -1) {
      // The value begins right after the key prefix. Try Snappy first
      // (LevelDB compresses values), then fall back to a raw window.
      const valueBuf = buf.subarray(idx + prefix.length, idx + prefix.length + cap);
      const decoded = snappyDecompressRaw(valueBuf);
      const value =
        decoded !== null && decoded.length > 0
          ? decoded.toString("utf8")
          : valueBuf.toString("utf8");
      pairs.push({ key: prefix, value });
      idx = buf.indexOf(prefix, idx + 1);
    }
  }
  return pairs;
}
