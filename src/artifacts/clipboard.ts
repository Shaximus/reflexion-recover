// Sub-scanner 2 — clipboard-history artifacts (brief: "easy/high").
//
// Formats handled:
//   clipman    ~/.local/share/clipman.json + clipman-primary.json — plain JSON
//              history. Parsed and EVERY string leaf is scanned (the on-disk
//              schema varies between clipman versions, so no field is
//              hardcoded); locations are the JSON paths of the leaves.
//   CopyQ       data dir SQLite backend -> structured read via better-sqlite3
//              (every table/row/column value scanned, locations name the
//              table/row/column). Flat-text fallback -> raw byte scan.
//              NOTE: better-sqlite3's native bindings are per-Node-ABI; on a
//              mismatch the loader returns null and we degrade to a raw byte
//              scan of the .sqlite file (note text/BLOBs are largely
//              plaintext — the same technique the notes scanner uses).
//   Klipper    RAM-only by design — no durable artifact, skipped (brief).
//
// The generic fallback from the brief ("wordlist-scan ~/.local/share,
// ~/.config/clipboard*, ~/.cache/clipboard*") is implemented as the orchestrator's
// directory walk + detection (detect.ts): files under any clipboard-ish directory
// and files named clipman*.json are collected and dispatched here.

import { readFile, stat } from "node:fs/promises";

import { isSqliteFile, rawScanBuffer, scanJsonLeaves, tryRequireBetterSqlite3 } from "./utils.js";
import type { ArtifactHit } from "./types.js";

/** Default per-file cap (512 MiB). */
export const DEFAULT_MAX_FILE_BYTES = 512 * 1024 * 1024;

/** The outcome of one clipboard scan. */
export interface ClipboardScanResult {
  hits: ArtifactHit[];
  scannedFiles: string[];
  scannedBytes: number;
  warnings: string[];
}

/**
 * Scan one clipboard-history file (a clipman JSON store, a CopyQ SQLite or
 * flat-text store, or any file under a clipboard-ish directory).
 */
export async function scanClipboardArtifact(
  path: string,
  opts: { maxFileBytes?: number } = {}
): Promise<ClipboardScanResult> {
  const maxFileBytes = opts.maxFileBytes ?? DEFAULT_MAX_FILE_BYTES;
  const result: ClipboardScanResult = {
    hits: [],
    scannedFiles: [],
    scannedBytes: 0,
    warnings: [],
  };

  let buf: Buffer;
  try {
    const size = (await stat(path)).size;
    if (size > maxFileBytes) {
      result.warnings.push(`${path}: ${size} bytes exceeds the ${maxFileBytes} byte cap — skipped`);
      return result;
    }
    buf = await readFile(path);
  } catch (err) {
    result.warnings.push(`${path}: ${String(err)}`);
    return result;
  }
  result.scannedFiles.push(path);
  result.scannedBytes += buf.length;

  // CopyQ (or any clipboard-ish) SQLite -> structured read when better-sqlite3
  // loads; raw scan otherwise.
  if (isSqliteFile(buf)) {
    const structured = scanSqliteClipboard(path, buf, result);
    if (structured) return result;
    result.hits.push(...rawScanBuffer("clipboard", path, buf));
    return result;
  }

  // clipman JSON (or any .json here) -> per-leaf scan.
  if (path.toLowerCase().endsWith(".json")) {
    try {
      const doc: unknown = JSON.parse(buf.toString("utf8"));
      result.hits.push(...scanJsonLeaves("clipboard", path, doc));
      return result;
    } catch (err) {
      result.warnings.push(`${path}: JSON parse failed (${(err as Error).message}) — raw scan instead`);
    }
  }

  // Flat-text fallback (CopyQ text backend, anything else).
  result.hits.push(...rawScanBuffer("clipboard", path, buf));
  return result;
}

/**
 * Structured CopyQ SQLite read. Returns true when it produced a result (even
 * if zero hits); false when better-sqlite3 is unavailable or the open failed,
 * in which case the caller falls back to a raw byte scan.
 */
function scanSqliteClipboard(
  path: string,
  _buf: Buffer,
  result: ClipboardScanResult
): boolean {
  const open = tryRequireBetterSqlite3();
  if (open === null) {
    result.warnings.push(
      `${path}: better-sqlite3 unavailable on this Node ABI — raw byte scan of the SQLite file instead`
    );
    return false;
  }
  let db;
  try {
    db = open(path);
  } catch (err) {
    result.warnings.push(`${path}: SQLite open failed (${(err as Error).message}) — raw byte scan instead`);
    return false;
  }
  try {
    const tables = db
      .prepare("SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%'")
      .all() as Array<{ name: string }>;
    for (const table of tables) {
      let rows: Array<Record<string, unknown>>;
      try {
        rows = db.prepare(`SELECT * FROM "${table.name.replace(/"/g, '""')}"`).all() as Array<
          Record<string, unknown>
        >;
      } catch (err) {
        result.warnings.push(`${path}: cannot read table "${table.name}" (${(err as Error).message})`);
        continue;
      }
      rows.forEach((row, rowIdx) => {
        for (const [col, value] of Object.entries(row)) {
          const valueBuf =
            typeof value === "string"
              ? Buffer.from(value, "utf8")
              : Buffer.isBuffer(value)
                ? value
                : value === null || value === undefined
                  ? null
                  : Buffer.from(String(value), "utf8");
          if (valueBuf === null) continue;
          for (const hit of rawScanBuffer("clipboard", path, valueBuf)) {
            result.hits.push({
              ...hit,
              location: `table "${table.name}" row ${rowIdx + 1} column "${col}" offset ${hit.offset}`,
            });
          }
        }
      });
    }
    return true;
  } finally {
    try {
      db.close();
    } catch {
      /* ignore close errors */
    }
  }
}
