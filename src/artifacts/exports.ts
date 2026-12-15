// Sub-scanner 4 — password-manager export files (brief: "easy/high").
//
// Formats handled (the encrypted LIVE stores .kdbx / .1pux are OUT OF SCOPE by
// design — they feed the existing password path, not artifact scanning):
//   Bitwarden JSON     {"encryptedItems": [...]} — parsed, and EVERY string
//                     leaf is scanned (notes, password, custom fields, card /
//                     identity fields); no field is hardcoded, so export-format
//                     drift cannot hide a secret. Locations are JSON paths.
//   Bitwarden CSV     header e.g. folder,favorite,type,name,notes,...,
//                     login_username,login_password — every cell scanned.
//   KeePassXC CSV/HTML  CSV headers Title/Username/Password/Comments (+ custom
//                     attribute columns); HTML export (raw-scanned below).
//   1Password CSV      title/username/password/notes — every cell scanned.
//   Anything else      raw byte scan (HTML exports land here: KeePass HTML
//                     note text is plaintext between tags, and the BIP-39
//                     wordlist tokenizer is tag-agnostic).
//
// CSV cells and JSON leaves are scanned with E's scanners; a minimal
// RFC-4180 parser (utils.parseCsv) covers quoted fields, "" escapes and
// embedded newlines without a dependency.

import { readFile, stat } from "node:fs/promises";

import { parseCsv, rawScanBuffer, scanCsvRows, scanJsonLeaves } from "./utils.js";
import type { ArtifactHit } from "./types.js";

/** Default per-file cap (512 MiB). */
export const DEFAULT_MAX_FILE_BYTES = 512 * 1024 * 1024;

/** The outcome of one exports scan. */
export interface ExportsScanResult {
  hits: ArtifactHit[];
  scannedFiles: string[];
  scannedBytes: number;
  warnings: string[];
}

/**
 * Scan one password-manager export file: JSON -> per-field leaf scan,
 * CSV-shaped text -> per-cell scan, anything else -> raw byte scan.
 */
export async function scanExportsArtifact(
  path: string,
  opts: { maxFileBytes?: number } = {}
): Promise<ExportsScanResult> {
  const maxFileBytes = opts.maxFileBytes ?? DEFAULT_MAX_FILE_BYTES;
  const result: ExportsScanResult = {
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

  const text = buf.toString("utf8");
  const head = text.slice(0, 512).trimStart();

  // JSON export (Bitwarden and friends): per-field structured scan.
  if (head.startsWith("{") || head.startsWith("[")) {
    try {
      const doc: unknown = JSON.parse(text);
      result.hits.push(...scanJsonLeaves("exports", path, doc));
      return result;
    } catch (err) {
      result.warnings.push(`${path}: JSON parse failed (${(err as Error).message}) — trying CSV, then raw scan`);
    }
  }

  // CSV export: per-cell structured scan (first line is the header).
  const firstLine = text.split(/\r?\n/, 1)[0] ?? "";
  if (firstLine.includes(",") && !/<html|<!doctype html/i.test(head)) {
    const rows = parseCsv(text);
    if (rows.length > 0) {
      result.hits.push(...scanCsvRows("exports", path, rows));
      return result;
    }
  }

  // Raw fallback: KeePass HTML exports and anything unrecognized.
  result.hits.push(...rawScanBuffer("exports", path, buf));
  return result;
}
