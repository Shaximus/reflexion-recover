// Shared helpers for the artifact sub-scanners.
//
// OFFLINE ONLY. Everything here is pure local byte handling + deliverable E's
// scanners (src/forensics/mnemonic-scanner.ts, key-scanner.ts) — no crypto or
// wordlist logic is duplicated.

import { createRequire } from "node:module";

import { scanForMnemonics } from "../forensics/mnemonic-scanner.js";
import { scanForPrivateKeys } from "../forensics/key-scanner.js";
import type { ArtifactHit, ArtifactType } from "./types.js";

/** SQLite database magic: the first 15 bytes of every .sqlite file. */
export const SQLITE_MAGIC = Buffer.from("SQLite format 3", "ascii");

/** True when `head` starts with the SQLite magic bytes. */
export function isSqliteFile(head: Buffer): boolean {
  return head.length >= SQLITE_MAGIC.length && head.subarray(0, 15).equals(SQLITE_MAGIC);
}

/**
 * Raw-scan a whole file buffer with E's scanners. Every hit's location is
 * "offset <n>" (n = byte offset in `buf`). Mnemonic hits are reported regardless
 * of checksum validity (invalid ones are leads worth showing); KEY hits are
 * filtered to VALID keys only here, matching the carver's hit-level filter
 * (carver.ts `.filter((k) => k.valid)`) — a bare 64-hex run outside the
 * secp256k1 range is usually a txid or hash, not a recoverable key.
 */
export function rawScanBuffer(
  artifactType: ArtifactType,
  sourcePath: string,
  buf: Buffer
): ArtifactHit[] {
  const hits: ArtifactHit[] = [];
  for (const m of scanForMnemonics(buf)) {
    hits.push({
      artifactType,
      sourcePath,
      kind: "mnemonic",
      offset: m.offset,
      location: `offset ${m.offset}`,
      phrase: m.phrase,
      wordCount: m.wordCount,
      checksumValid: m.checksumValid,
    });
  }
  for (const k of scanForPrivateKeys(buf).filter((k) => k.valid)) {
    hits.push({
      artifactType,
      sourcePath,
      kind: "key",
      offset: k.offset,
      location: `offset ${k.offset}`,
      key: k.key,
      format: k.format,
      valid: k.valid,
    });
  }
  return hits;
}

/** A string leaf extracted from a parsed JSON document, with its path. */
export interface JsonStringLeaf {
  /** Dotted/bracketed JSON path, e.g. `encryptedItems[0].notes`. */
  path: string;
  value: string;
}

/**
 * Walk a parsed JSON value and collect every non-empty string leaf with its
 * path. Used for Bitwarden JSON exports and clipman history files: the shape
 * varies between export versions, so every string field is scanned rather than
 * a hardcoded field list.
 */
export function walkJsonStrings(
  value: unknown,
  path: string,
  out: JsonStringLeaf[]
): void {
  if (typeof value === "string") {
    if (value.length > 0) out.push({ path: path === "" ? "(root)" : path, value });
    return;
  }
  if (Array.isArray(value)) {
    value.forEach((v, i) => walkJsonStrings(v, `${path}[${i}]`, out));
    return;
  }
  if (value !== null && typeof value === "object") {
    for (const [k, v] of Object.entries(value as Record<string, unknown>)) {
      walkJsonStrings(v, path === "" ? k : `${path}.${k}`, out);
    }
  }
}

/**
 * Scan every string leaf of a parsed JSON document with E's scanners.
 * Locations are "<json path> offset <n>" (n = offset within the field value).
 */
export function scanJsonLeaves(
  artifactType: ArtifactType,
  sourcePath: string,
  doc: unknown
): ArtifactHit[] {
  const hits: ArtifactHit[] = [];
  const leaves: JsonStringLeaf[] = [];
  walkJsonStrings(doc, "", leaves);
  for (const leaf of leaves) {
    const buf = Buffer.from(leaf.value, "utf8");
    for (const hit of rawScanBuffer(artifactType, sourcePath, buf)) {
      hits.push({ ...hit, location: `${leaf.path} offset ${hit.offset}` });
    }
  }
  return hits;
}

/**
 * Minimal RFC-4180 CSV parser: quoted fields, "" escapes inside quotes,
 * embedded newlines inside quotes, CRLF or LF row separators. Returns rows of
 * raw field values (quotes stripped, unescaping applied). Used for Bitwarden /
 * KeePassXC / 1Password export CSVs — no dependency needed.
 */
export function parseCsv(text: string): string[][] {
  const rows: string[][] = [];
  let row: string[] = [];
  let field = "";
  let inQuotes = false;
  let i = 0;
  const n = text.length;
  while (i < n) {
    const c = text[i] as string;
    if (inQuotes) {
      if (c === '"') {
        if (text[i + 1] === '"') {
          field += '"';
          i += 2;
          continue;
        }
        inQuotes = false;
        i++;
        continue;
      }
      field += c;
      i++;
      continue;
    }
    if (c === '"') {
      inQuotes = true;
      i++;
      continue;
    }
    if (c === ",") {
      row.push(field);
      field = "";
      i++;
      continue;
    }
    if (c === "\r" && text[i + 1] === "\n") {
      row.push(field);
      rows.push(row);
      row = [];
      field = "";
      i += 2;
      continue;
    }
    if (c === "\n") {
      row.push(field);
      rows.push(row);
      row = [];
      field = "";
      i++;
      continue;
    }
    field += c;
    i++;
  }
  if (field !== "" || row.length > 0) {
    row.push(field);
    rows.push(row);
  }
  return rows.filter((r) => !(r.length === 1 && r[0] === ""));
}

/**
 * Scan every cell of a parsed CSV with E's scanners. Row 1 is treated as the
 * header; data rows are numbered from 1. Locations are
 * "row <n> column \"<header>\" offset <k>".
 */
export function scanCsvRows(
  artifactType: ArtifactType,
  sourcePath: string,
  rows: string[][]
): ArtifactHit[] {
  const hits: ArtifactHit[] = [];
  if (rows.length === 0) return hits;
  const header = rows[0] ?? [];
  for (let r = 1; r < rows.length; r++) {
    const cells = rows[r] ?? [];
    for (let c = 0; c < cells.length; c++) {
      const cell = cells[c] ?? "";
      if (cell === "") continue;
      const buf = Buffer.from(cell, "utf8");
      const colName = header[c] ?? String(c);
      for (const hit of rawScanBuffer(artifactType, sourcePath, buf)) {
        hits.push({
          ...hit,
          location: `row ${r} column "${colName}" offset ${hit.offset}`,
        });
      }
    }
  }
  return hits;
}

/**
 * Sanitize a file basename for use inside an output filename: keep
 * [A-Za-z0-9._-], replace everything else with "_", cap at 60 characters.
 */
export function slugifyBasename(basename: string): string {
  const slug = basename.replace(/[^A-Za-z0-9._-]+/g, "_");
  return slug.length > 60 ? slug.slice(0, 60) : slug;
}

/**
 * Lazily load better-sqlite3. The native bindings are compiled per Node ABI;
 * on a mismatch (or any load failure) this returns null and callers fall back
 * to raw byte scanning. Never throws.
 */
export function tryRequireBetterSqlite3(): ((path: string) => BetterSqlite3Like) | null {
  try {
    const req = createRequire(import.meta.url);
    // better-sqlite3 is CJS: module.exports IS the Database constructor.
    const Database = req("better-sqlite3") as new (
      path: string,
      opts?: Record<string, unknown>
    ) => BetterSqlite3Like;
    return (p: string) => new Database(p, { readonly: true, fileMustExist: true });
  } catch {
    return null;
  }
}

/** Minimal structural type of the better-sqlite3 Database we drive. */
export interface BetterSqlite3Like {
  prepare(sql: string): {
    all(...params: unknown[]): unknown[];
  };
  close(): void;
}
