// `recover artifacts` orchestrator — scan secret-bearing artifacts on the
// local machine for BIP-39 mnemonics and raw private keys.
//
// OFFLINE ONLY: pure local file I/O + deliverable E's scanners
// (src/forensics/mnemonic-scanner.ts, key-scanner.ts). No network, no new
// crypto or wordlist logic.
//
// FLOW: each input path is auto-detected (see detect.ts for the documented
// heuristics) and dispatched to its sub-scanner:
//   browser    -> browser.ts    (LevelDB stores under Chromium profiles)
//   clipboard  -> clipboard.ts   (clipman JSON, CopyQ SQLite/flat-text)
//   shell      -> shell.ts       (bash/zsh/fish/PSReadline history, line-located)
//   exports    -> exports.ts     (Bitwarden/KeePassXC/1Password JSON+CSV+HTML)
//   notes      -> notes.ts       (Apple/Samsung Notes SQLite, raw scan)
//   unknown    -> generic raw byte scan, hits typed "unknown"
// A directory that is not a browser store is walked for recognizable artifact
// files (collectKnownArtifacts) and each collected file is dispatched
// individually. A missing path, a --type filter mismatch, or an oversize file
// becomes a `skipped` entry with a reason — never a crash.
//
// HIT POLICY (mirrors the carver's CarveResult semantics): ALL mnemonic hits
// are reported (including checksum-invalid leads); KEY hits are reported only
// when valid (a bare 64-hex run outside the secp256k1 range is usually a txid
// or hash, and the carver applies the same valid-only filter).
//
// SECRETS: recovered phrases/keys travel in the hit fields and are written to
// --output-dir files (see writeArtifactSecrets). They never reach log files;
// the CLI prints the "secure or wipe" warning and, without --output-dir,
// prints the secrets to the terminal only (logger.reportSecret).
//
// OUTPUT FILENAME CONVENTION (carver-style, per artifact type subdir):
//   <outputDir>/<artifactType>/mnemonic-<NNN>-<slug>-<offset12>.txt
//   <outputDir>/<artifactType>/privkey-<NNN>-<format>-<slug>-<offset12>.txt
// NNN = zero-padded index of the hit within the run, slug = sanitized source
// basename, offset12 = zero-padded byte offset in the scanned buffer. File
// CONTENT is the bare secret (phrase / key), exactly like the carver's files.

import { mkdir, readFile, stat, writeFile } from "node:fs/promises";
import { basename, join, resolve } from "node:path";

import {
  collectKnownArtifacts,
  detectDirType,
  detectFileType,
  readHead,
  statOrNull,
} from "./detect.js";
import { scanBrowserArtifact } from "./browser.js";
import { scanClipboardArtifact } from "./clipboard.js";
import { scanExportsArtifact } from "./exports.js";
import { scanNotesArtifact } from "./notes.js";
import { scanShellArtifact } from "./shell.js";
import { rawScanBuffer, slugifyBasename } from "./utils.js";
import type {
  ArtifactFilter,
  ArtifactHit,
  ArtifactScanReport,
  ArtifactType,
} from "./types.js";

/** Default per-file cap (512 MiB; E's scanners are linear, reading is the cost). */
export const DEFAULT_MAX_FILE_BYTES = 512 * 1024 * 1024;

/** Values accepted by `--type`. */
export const VALID_FILTERS: readonly string[] = [
  "browser",
  "clipboard",
  "shell",
  "exports",
  "notes",
  "all",
];

/** Options for a scan run. */
export interface ScanArtifactsOptions {
  /** Only scan this artifact type (default "all"). */
  type?: ArtifactFilter;
  /** Write recovered secrets to files under this directory. */
  outputDir?: string;
  /** Per-file size cap in bytes (default 512 MiB). */
  maxFileBytes?: number;
}

/**
 * Scan the given paths (files or directories) for BIP-39 mnemonics and raw
 * private keys. Returns the full report: hits with artifact type + source +
 * location, skipped paths with reasons, and the secret files written under
 * outputDir when one was given.
 */
export async function scanArtifacts(
  inputPaths: string[],
  opts: ScanArtifactsOptions = {}
): Promise<ArtifactScanReport> {
  const filter: ArtifactFilter = opts.type ?? "all";
  if (!VALID_FILTERS.includes(filter)) {
    throw new Error(
      `scanArtifacts: invalid --type "${filter}" — expected one of: ${VALID_FILTERS.join(" | ")}`
    );
  }
  const maxFileBytes = opts.maxFileBytes ?? DEFAULT_MAX_FILE_BYTES;

  const report: ArtifactScanReport = {
    inputPaths: inputPaths.map((p) => resolve(p)),
    hits: [],
    scannedFiles: [],
    scannedBytes: 0,
    skipped: [],
    warnings: [],
    writtenFiles: [],
    outputDir: opts.outputDir,
  };

  for (const input of inputPaths) {
    const abs = resolve(input);
    const st = await statOrNull(abs);
    if (st === null) {
      report.skipped.push({ path: abs, reason: "path does not exist" });
      continue;
    }
    if (st.isDirectory()) {
      await scanDirectory(abs, filter, maxFileBytes, report);
      continue;
    }
    const head = await readHead(abs, 4096);
    await dispatchFile(
      abs,
      detectFileType(abs, head ?? Buffer.alloc(0)),
      filter,
      maxFileBytes,
      report
    );
  }

  if (opts.outputDir !== undefined) {
    await mkdir(opts.outputDir, { recursive: true });
    report.writtenFiles = await writeArtifactSecrets(report.hits, opts.outputDir);
  }
  return report;
}

/** Directory entry: browser store -> direct scan; otherwise walk + dispatch. */
async function scanDirectory(
  dir: string,
  filter: ArtifactFilter,
  maxFileBytes: number,
  report: ArtifactScanReport
): Promise<void> {
  const detection = await detectDirType(dir);
  if (detection === "browser") {
    if (!filterPasses(filter, "browser")) {
      report.skipped.push({ path: dir, reason: `detected "browser", filtered to "${filter}"` });
      return;
    }
    const result = await scanBrowserArtifact(dir, { maxFileBytes });
    absorb(result, report);
    return;
  }

  // "mixed": collect recognizable artifact files and dispatch each.
  const collected = await collectKnownArtifacts(dir);
  if (collected.length === 0) {
    report.skipped.push({
      path: dir,
      reason: "no recognizable artifacts found (expected shell history, clipman/CopyQ stores, password-manager exports, note databases or Chromium LevelDB stores)",
    });
    return;
  }
  for (const item of collected) {
    await dispatchFile(item.path, item.type, filter, maxFileBytes, report);
  }
}

/** Dispatch one file to its sub-scanner, honouring the --type filter. */
async function dispatchFile(
  path: string,
  type: ArtifactType,
  filter: ArtifactFilter,
  maxFileBytes: number,
  report: ArtifactScanReport
): Promise<void> {
  if (!filterPasses(filter, type)) {
    report.skipped.push({ path, reason: `detected "${type}", filtered to "${filter}"` });
    return;
  }
  let size: number;
  try {
    size = (await stat(path)).size;
  } catch (err) {
    report.skipped.push({ path, reason: String(err) });
    return;
  }
  if (size > maxFileBytes) {
    report.skipped.push({ path, reason: `${size} bytes exceeds the ${maxFileBytes} byte cap` });
    return;
  }

  switch (type) {
    case "browser": {
      // Collected LevelDB directory during a walk.
      const result = await scanBrowserArtifact(path, { maxFileBytes });
      absorb(result, report);
      return;
    }
    case "clipboard": {
      const result = await scanClipboardArtifact(path, { maxFileBytes });
      absorb(result, report);
      return;
    }
    case "shell": {
      const result = await scanShellArtifact(path, { maxFileBytes });
      absorb(result, report);
      return;
    }
    case "exports": {
      const result = await scanExportsArtifact(path, { maxFileBytes });
      absorb(result, report);
      return;
    }
    case "notes": {
      const result = await scanNotesArtifact(path, { maxFileBytes });
      absorb(result, report);
      return;
    }
    case "unknown": {
      // Generic raw scan — the documented behaviour for unrecognized files.
      const buf = await readFile(path);
      report.scannedFiles.push(path);
      report.scannedBytes += buf.length;
      report.hits.push(...rawScanBuffer("unknown", path, buf));
      return;
    }
  }
}

/** True when `type` passes the --type filter ("all" passes everything). */
function filterPasses(filter: ArtifactFilter, type: ArtifactType): boolean {
  return filter === "all" || filter === type;
}

/** Merge a sub-scanner result into the report. */
function absorb(
  result: { hits: ArtifactHit[]; scannedFiles: string[]; scannedBytes: number; warnings: string[] },
  report: ArtifactScanReport
): void {
  report.hits.push(...result.hits);
  for (const f of result.scannedFiles) {
    if (!report.scannedFiles.includes(f)) report.scannedFiles.push(f);
  }
  report.scannedBytes += result.scannedBytes;
  report.warnings.push(...result.warnings);
}

/**
 * Write every hit's secret under `<outputDir>/<artifactType>/` using the
 * carver-style filename convention documented in this file's header. All
 * mnemonic hits are written; key hits are written only when valid (the carver's
 * convention). Returns the written file paths.
 */
export async function writeArtifactSecrets(
  hits: ArtifactHit[],
  outputDir: string
): Promise<string[]> {
  const written: string[] = [];
  for (let i = 0; i < hits.length; i++) {
    const hit = hits[i] as ArtifactHit;
    const slug = slugifyBasename(basename(hit.sourcePath));
    const idx = String(i).padStart(3, "0");
    const offset = String(hit.offset).padStart(12, "0");
    const dir = join(outputDir, hit.artifactType);
    let path: string;
    let content: string;
    if (hit.kind === "mnemonic") {
      path = join(dir, `mnemonic-${idx}-${slug}-${offset}.txt`);
      content = hit.phrase;
    } else {
      if (!hit.valid) continue; // valid keys only — carver convention
      path = join(dir, `privkey-${idx}-${hit.format}-${slug}-${offset}.txt`);
      content = hit.key;
    }
    try {
      await mkdir(dir, { recursive: true });
      await writeFile(path, content, "utf8");
      written.push(path);
    } catch {
      // Best-effort, matching the carver: an unwritable output dir must not
      // fail the whole scan.
    }
  }
  return written;
}
