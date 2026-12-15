// Sub-scanner 5 — note-taking app databases (brief: "easy/medium").
//
// Targets: Apple Notes ~/Library/Group Containers/group.com.apple.notes/
// NoteStore.sqlite (Core Data), Samsung Notes SQLite (phone backups; the
// Windows UWP variant lives under %LocalAppData%\Packages\), and any other
// non-clipboard SQLite store detected as "notes".
//
// METHOD (the brief's required easy tier): raw byte scan with E's scanners —
// note text and BLOBs are largely plaintext, the same technique the carver
// uses. Locations are byte offsets in the .sqlite file.
//
// The optional medium tier (parsing ZICCLOUDSYNCINGOBJECT / ZICNOTEDATA for
// clean note boundaries) is SKIPPED by design: raw scanning finds the same
// phrases, and better-sqlite3's native bindings are per-Node-ABI anyway (on a
// mismatch — as on this repo's Node 24 baseline — the structured path could
// not run even if written).

import { readFile, stat } from "node:fs/promises";

import { rawScanBuffer } from "./utils.js";
import type { ArtifactHit } from "./types.js";

/** Default per-file cap (512 MiB). */
export const DEFAULT_MAX_FILE_BYTES = 512 * 1024 * 1024;

/** The outcome of one notes scan. */
export interface NotesScanResult {
  hits: ArtifactHit[];
  scannedFiles: string[];
  scannedBytes: number;
  warnings: string[];
}

/** Raw-scan one note database (.sqlite) with E's scanners. */
export async function scanNotesArtifact(
  path: string,
  opts: { maxFileBytes?: number } = {}
): Promise<NotesScanResult> {
  const maxFileBytes = opts.maxFileBytes ?? DEFAULT_MAX_FILE_BYTES;
  const result: NotesScanResult = {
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

  result.hits.push(...rawScanBuffer("notes", path, buf));
  return result;
}
