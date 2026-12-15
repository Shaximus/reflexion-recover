// Sub-scanner 1 — Chromium browser profile scan (brief: "easy/high").
//
// Targets the three profile shapes named in the brief:
//   <profile>/Local Extension Settings/<ext-id>/   (MetaMask & friends —
//                                                   extension IDs are ENUMERATED,
//                                                   never hardcoded)
//   <profile>/Local Storage/leveldb                (site localStorage)
//   <profile>/IndexedDB/                           (leveldb-backed per origin)
// Any of these IS a LevelDB store, so the scanner is LevelDB-generic: it finds
// every LevelDB directory under the given root (a user-data root, a profile
// directory like Default / Profile 1, or the store itself) and scans each.
//
// SCAN STRATEGY (two complementary passes per LevelDB directory):
//   1. RAW pass (always): run E's scanners directly over the bytes of every
//      *.log and *.ldb file. The WAL (*.log) is always uncompressed, so live
//      and recently-overwritten vault records are found at exact file/offset
//      locations. *.ldb blocks are usually Snappy-compressed, but Snappy
//      stores short literals as raw bytes — short seed phrases often survive
//      a raw scan; this pass simply cannot be guaranteed on compressed blocks.
//   2. STRUCTURED pass (best-effort): copy the LevelDB directory to a temp
//      dir (size-capped) and open the COPY with classic-level, which natively
//      decompresses Snappy and replays the WAL — every live key→value pair is
//      scanned and reported at its leveldb key. Copying (instead of opening
//      the source) keeps the "read-only, source untouched" promise AND defeats
//      Chrome's exclusive LOCK when a browser is running. classic-level is
//      resolved lazily; any failure degrades to the raw pass with a warning.
//
// DEDUP: within one LevelDB directory, the structured pass only reports a
// phrase/key string the raw pass did not already report (the raw pass runs
// first and owns the file/offset location).

import { cp, mkdtemp, readFile, readdir, rm, stat } from "node:fs/promises";
import { createRequire } from "node:module";
import { tmpdir } from "node:os";
import { join } from "node:path";

import { isLevelDbDir } from "./detect.js";
import { rawScanBuffer } from "./utils.js";
import type { ArtifactHit } from "./types.js";

/** Default per-file cap for the raw pass (512 MiB — E's scanners are linear). */
export const DEFAULT_MAX_FILE_BYTES = 512 * 1024 * 1024;

/** Default cap for the temp copy used by the structured pass (256 MiB). */
export const DEFAULT_MAX_LEVELDB_COPY_BYTES = 256 * 1024 * 1024;

/** Depth cap for finding LevelDB directories under a user-data root. */
const MAX_WALK_DEPTH = 12;

/** Directories never descended into while walking. */
const SKIP_DIRS = new Set(["node_modules", ".git", "dist", "build"]);

/** The outcome of one browser-profile scan run. */
export interface BrowserScanResult {
  hits: ArtifactHit[];
  scannedFiles: string[];
  scannedBytes: number;
  /** Non-fatal notes (classic-level unavailable, oversize store, ...). */
  warnings: string[];
}

export interface BrowserScanOptions {
  maxFileBytes?: number;
  maxLevelDbCopyBytes?: number;
}

/** Minimal structural type of the classic-level DB we drive. */
interface ClassicLevelLike {
  open(): Promise<void>;
  close(): Promise<void>;
  iterator(opts?: { valueEncoding?: string }): AsyncIterable<[unknown, unknown]>;
}

/**
 * Scan a Chromium user-data root / profile directory / LevelDB store for
 * mnemonics and raw keys. Finds every LevelDB directory at or under `rootPath`
 * and applies the two-pass strategy documented above.
 */
export async function scanBrowserArtifact(
  rootPath: string,
  opts: BrowserScanOptions = {}
): Promise<BrowserScanResult> {
  const maxFileBytes = opts.maxFileBytes ?? DEFAULT_MAX_FILE_BYTES;
  const maxLevelDbCopyBytes = opts.maxLevelDbCopyBytes ?? DEFAULT_MAX_LEVELDB_COPY_BYTES;

  const result: BrowserScanResult = {
    hits: [],
    scannedFiles: [],
    scannedBytes: 0,
    warnings: [],
  };

  let isDir = false;
  try {
    isDir = (await stat(rootPath)).isDirectory();
  } catch {
    result.warnings.push(`${rootPath}: not readable — skipped`);
    return result;
  }
  if (!isDir) {
    result.warnings.push(`${rootPath}: browser scan needs a directory — skipped`);
    return result;
  }

  const dirs = await findLevelDbDirs(rootPath);
  if (dirs.length === 0) {
    result.warnings.push(`${rootPath}: no LevelDB stores found`);
    return result;
  }

  for (const dir of dirs) {
    await scanLevelDbDir(dir, maxFileBytes, maxLevelDbCopyBytes, result);
  }
  return result;
}

/** Collect every LevelDB directory at or under `root` (root itself included). */
async function findLevelDbDirs(root: string): Promise<string[]> {
  const found: string[] = [];
  const walk = async (dir: string, depth: number): Promise<void> => {
    if (depth > MAX_WALK_DEPTH) return;
    if (await isLevelDbDir(dir)) {
      found.push(dir);
      return; // do not descend into a store
    }
    let entries;
    try {
      entries = await readdir(dir, { withFileTypes: true });
    } catch {
      return;
    }
    for (const ent of entries) {
      if (!ent.isDirectory() || SKIP_DIRS.has(ent.name)) continue;
      await walk(join(dir, ent.name), depth + 1);
    }
  };
  await walk(root, 0);
  return found;
}

/** Scan one LevelDB directory: raw pass over *.log/*.ldb, then structured pass. */
async function scanLevelDbDir(
  dir: string,
  maxFileBytes: number,
  maxLevelDbCopyBytes: number,
  result: BrowserScanResult
): Promise<void> {
  let entries: string[];
  try {
    entries = await readdir(dir);
  } catch (err) {
    result.warnings.push(`${dir}: ${String(err)}`);
    return;
  }

  // -- Raw pass: *.log (WAL, uncompressed) and *.ldb (Snappy; literals survive).
  const rawTargets = entries.filter((e) => /\.(log|ldb)$/i.test(e));
  for (const name of rawTargets) {
    const file = join(dir, name);
    let buf: Buffer;
    try {
      const size = (await stat(file)).size;
      if (size > maxFileBytes) {
        result.warnings.push(`${file}: ${size} bytes exceeds the ${maxFileBytes} byte cap — skipped`);
        continue;
      }
      buf = await readFile(file);
    } catch (err) {
      result.warnings.push(`${file}: ${String(err)}`);
      continue;
    }
    result.scannedFiles.push(file);
    result.scannedBytes += buf.length;
    result.hits.push(...rawScanBuffer("browser", file, buf));
  }

  // -- Structured pass: temp copy + classic-level (decompresses Snappy .ldb).
  const seen = new Set<string>(
    result.hits
      .filter((h) => h.sourcePath.startsWith(dir))
      .map((h) => (h.kind === "mnemonic" ? h.phrase : h.key))
  );
  await structuredPass(dir, maxLevelDbCopyBytes, seen, result);
}

/** Copy the store to a temp dir, open it with classic-level, scan every pair. */
async function structuredPass(
  dir: string,
  maxLevelDbCopyBytes: number,
  seenSecrets: Set<string>,
  result: BrowserScanResult
): Promise<void> {
  // Size-cap the copy: sum the store's file sizes first.
  let totalSize = 0;
  try {
    for (const name of await readdir(dir)) {
      totalSize += (await stat(join(dir, name))).size;
    }
  } catch {
    return;
  }
  if (totalSize > maxLevelDbCopyBytes) {
    result.warnings.push(
      `${dir}: ${totalSize} bytes exceeds the ${maxLevelDbCopyBytes} byte copy cap — raw scan results only`
    );
    return;
  }

  const ClassicLevel = loadClassicLevel();
  if (ClassicLevel === null) {
    result.warnings.push(`${dir}: classic-level unavailable — raw scan results only`);
    return;
  }

  let tmpRoot: string | null = null;
  try {
    tmpRoot = await mkdtemp(join(tmpdir(), "recover-artifacts-"));
    const copy = join(tmpRoot, "db");
    await cp(dir, copy, { recursive: true });

    const db = new ClassicLevel(copy);
    try {
      await db.open();
    } catch (err) {
      result.warnings.push(`${dir}: classic-level open failed (${(err as Error).message}) — raw scan results only`);
      return;
    }
    try {
      for await (const [key, value] of db.iterator({ valueEncoding: "buffer" })) {
        const keyText = typeof key === "string" ? key : Buffer.from(key as Uint8Array).toString("utf8");
        const valueBuf = Buffer.from(value as Uint8Array);
        for (const hit of rawScanBuffer("browser", dir, valueBuf)) {
          const secret = hit.kind === "mnemonic" ? hit.phrase : hit.key;
          if (seenSecrets.has(secret)) continue; // raw pass already reported it
          seenSecrets.add(secret);
          result.hits.push({
            ...hit,
            sourcePath: dir,
            location: `leveldb key "${keyText}" offset ${hit.offset}`,
          });
        }
      }
    } finally {
      await db.close().catch(() => {
        /* ignore close errors on a temp copy */
      });
    }
  } catch (err) {
    result.warnings.push(`${dir}: structured pass failed (${(err as Error).message})`);
  } finally {
    if (tmpRoot !== null) {
      await rm(tmpRoot, { recursive: true, force: true }).catch(() => {
        /* best-effort temp cleanup */
      });
    }
  }
}

/**
 * Lazily load classic-level. v1.x exposes the constructor as the named export
 * `ClassicLevel`; older/other shapes export it directly. Never throws.
 */
function loadClassicLevel(): (new (location: string) => ClassicLevelLike) | null {
  try {
    const req = createRequire(import.meta.url);
    const mod = req("classic-level") as { ClassicLevel?: unknown };
    const ctor = (mod && typeof mod === "object" && "ClassicLevel" in mod
      ? mod.ClassicLevel
      : mod) as new (location: string) => ClassicLevelLike;
    return typeof ctor === "function" ? ctor : null;
  } catch {
    return null;
  }
}


