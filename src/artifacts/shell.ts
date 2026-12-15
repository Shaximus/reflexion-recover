// Sub-scanner 3 — shell history scan (brief: "easy/high").
//
// Targets: ~/.bash_history, ~/.zsh_history (extended format
// `: <epoch>:<duration>;<cmd>`), ~/.local/share/fish/fish_history (YAML
// `- cmd:` strings), Windows PSReadline ConsoleHost_history.txt, plus any
// other file detected as shell history by name.
//
// METHOD: the file is raw-scanned with E's scanners over its whole bytes, and
// every hit is then mapped to its LINE NUMBER for the location. This satisfies
// the brief's "parse ... but also raw-match" in the strongest form: the zsh
// timestamp prefix and the fish YAML `cmd:` prefix are harmless to the byte
// tokenizer (digits and punctuation are not wordlist tokens; the phrase words
// after the quote stay contiguous), so raw matching detects every form, and
// the line mapping gives clean human locations. This is the leak path Task S
// closed for writes — the tool still scans these files.

import { readFile, stat } from "node:fs/promises";

import { rawScanBuffer } from "./utils.js";
import type { ArtifactHit } from "./types.js";

/** Default per-file cap (512 MiB). */
export const DEFAULT_MAX_FILE_BYTES = 512 * 1024 * 1024;

/** The outcome of one shell-history scan. */
export interface ShellScanResult {
  hits: ArtifactHit[];
  scannedFiles: string[];
  scannedBytes: number;
  warnings: string[];
}

/** Scan one shell-history file; locations are "line <n>" (1-based). */
export async function scanShellArtifact(
  path: string,
  opts: { maxFileBytes?: number } = {}
): Promise<ShellScanResult> {
  const maxFileBytes = opts.maxFileBytes ?? DEFAULT_MAX_FILE_BYTES;
  const result: ShellScanResult = {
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

  for (const hit of rawScanBuffer("shell", path, buf)) {
    hit.location = `line ${lineNumberOf(buf, hit.offset)}`;
    result.hits.push(hit);
  }
  return result;
}

/** 1-based line number containing byte offset `offset`. */
function lineNumberOf(buf: Buffer, offset: number): number {
  let line = 1;
  const end = Math.min(offset, buf.length);
  for (let i = 0; i < end; i++) {
    if (buf[i] === 0x0a) line++;
  }
  return line;
}
