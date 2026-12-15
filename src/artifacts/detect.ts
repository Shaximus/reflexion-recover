// Artifact type detection — the documented heuristics `recover artifacts` uses
// to auto-detect what a given path is (brief: "directory structure / filename /
// content shape").
//
// OFFLINE ONLY: filename matching + content sniffing of a small head buffer.
//
// FILE HEURISTICS (checked in this order; first match wins):
//   1. shell     — basename is a known shell-history file name
//                  (bash/zsh/sh/fish/PowerShell PSReadline).
//   2. clipboard — basename matches clipman(-primary).json, OR any parent
//                  directory name matches /clip|copyq/i (the generic clipboard
//                  fallback: anything stored under a clipboard-ish directory is
//                  treated as clipboard content).
//   3. notes     — file starts with the SQLite magic AND the path is NOT
//                  clipboard-ish (clipboard-ish SQLite is CopyQ -> rule 2).
//                  Apple Notes / Samsung Notes / any non-clipboard .sqlite/.db
//                  lands here and gets a raw byte scan.
//   4. exports   — content shape: head contains the Bitwarden JSON marker
//                  `"encryptedItems"`; OR the first CSV line's header contains
//                  a "password"-ish column plus an export-ish column (covers
//                  Bitwarden `login_password`, KeePassXC `Password`,
//                  1Password `password`); OR a .html/.htm file containing
//                  <html/<table/<td> (KeePass HTML export).
//   5. unknown   — everything else. Unknown files get a generic raw byte scan
//                  with E's scanners (hits are typed "unknown"); a specific
//                  --type filter skips them.
//
// DIRECTORY HEURISTICS:
//   browser — the directory itself is a LevelDB store (holds *.log/*.ldb files
//             or CURRENT+LOCK), OR any subdirectory within 4 levels is named
//             "Local Storage", "Local Extension Settings" or "IndexedDB" (the
//             Chromium profile fingerprint; covers user-data roots, profile
//             directories like Default / Profile 1, and the three brief targets
//             in one walk).
//   mixed   — anything else. The orchestrator walks it (depth/size capped) and
//             collects recognizable artifact files (shell-history names,
//             clipman JSON, clipboard-ish directories, export-shaped
//             .csv/.json/.html files, SQLite stores, LevelDB directories), then
//             dispatches each through the file heuristics above.

import { open, readdir, stat } from "node:fs/promises";
import { basename, join } from "node:path";

import { isSqliteFile } from "./utils.js";
import type { ArtifactType } from "./types.js";

/** Known shell-history file names (the brief's list, plus common variants). */
export const SHELL_HISTORY_NAMES = new Set<string>([
  "bash_history",
  ".bash_history",
  "sh_history",
  ".sh_history",
  "zsh_history",
  ".zsh_history",
  ".zshhistory",
  "fish_history",
  "ConsoleHost_history.txt",
]);

/** clipman history files (Hyprland / sway clipboard managers). */
const CLIPMAN_JSON_RE = /^clipman(-primary)?\.json$/i;

/** Generic clipboard fallback: any path segment naming a clipboard store. */
const CLIPBOARD_PATH_RE = /clip|copyq/i;

/** Chromium profile structure markers (directory names). */
const CHROMIUM_MARKERS = new Set([
  "Local Storage",
  "Local Extension Settings",
  "IndexedDB",
]);

/** Directories never walked during generic collection. */
const WALK_SKIP_DIRS = new Set(["node_modules", ".git", "dist", "build", "__pycache__"]);

/** Extensions the generic directory walk collects for content sniffing. */
const COLLECT_EXTENSIONS = new Set([".csv", ".json", ".html", ".htm", ".sqlite", ".sqlite3", ".db"]);

/** True when any parent directory of `path` matches the clipboard heuristic. */
export function hasClipboardishParent(path: string): boolean {
  // Check every ancestor directory name, not just the immediate parent: a file
  // under ~/.local/share/clipman-stuff/ is clipboard content too.
  let dir = path;
  for (let i = 0; i < 12; i++) {
    const parent = join(dir, "..");
    if (parent === dir) break;
    dir = parent;
    if (CLIPBOARD_PATH_RE.test(basename(dir))) return true;
  }
  return false;
}

/**
 * Detect a file's artifact type. `head` must be at least the first 4 KiB of
 * the file (enough for the SQLite magic, the Bitwarden JSON marker and the CSV
 * header line); the CSV/JSON sniffers are head-only by design.
 */
export function detectFileType(path: string, head: Buffer): ArtifactType {
  const name = basename(path);

  // 1. Shell history by name.
  if (SHELL_HISTORY_NAMES.has(name)) return "shell";

  // 2. Clipboard by name (clipman) or by clipboard-ish parent directory.
  if (CLIPMAN_JSON_RE.test(name)) return "clipboard";
  if (hasClipboardishParent(path)) return "clipboard";

  // 3. SQLite -> notes (unless clipboard-ish, which rule 2 already claimed).
  if (isSqliteFile(head)) return "notes";

  // 4. Exports by content shape.
  const headText = head.toString("utf8", 0, Math.min(head.length, 4096));
  if (headText.includes('"encryptedItems"')) return "exports"; // Bitwarden JSON export
  if (looksLikeExportCsv(headText)) return "exports";
  const lower = name.toLowerCase();
  if (
    (lower.endsWith(".html") || lower.endsWith(".htm")) &&
    /<html|<table|<td/i.test(headText)
  ) {
    return "exports"; // KeePass/KeePassXC HTML export
  }

  // 5. Unknown -> generic raw scan.
  return "unknown";
}

/**
 * True when the text's first CSV line looks like a password-manager export
 * header: a "password"-ish column plus an export-ish column. Covers Bitwarden
 * (`login_password`, `notes`), KeePassXC (`Password`, `Title`/`Comments`) and
 * 1Password (`password`, `title`/`notes`).
 */
function looksLikeExportCsv(headText: string): boolean {
  const firstLine = headText.split(/\r?\n/, 1)[0];
  if (firstLine === undefined) return false;
  const lower = firstLine.toLowerCase();
  if (!lower.includes(",")) return false; // not CSV-shaped
  const hasPassword = lower.includes("password");
  const hasExportCol =
    lower.includes("title") ||
    lower.includes("username") ||
    lower.includes("notes") ||
    lower.includes("comments") ||
    lower.includes("url");
  return hasPassword && hasExportCol;
}

/** Directory detection outcome. */
export type DirDetection = "browser" | "mixed";

/**
 * Detect a directory's artifact type (see the header for the heuristics).
 * Returns "browser" when the Chromium profile fingerprint is present anywhere
 * within 4 levels, "mixed" otherwise (the orchestrator walks it).
 */
export async function detectDirType(path: string): Promise<DirDetection> {
  if (await isLevelDbDir(path)) return "browser";
  if (await hasChromiumFingerprint(path, 0)) return "browser";
  return "mixed";
}

/**
 * True when `dir` looks like a LevelDB store: it holds at least one *.log or
 * *.ldb file, or both CURRENT and LOCK (the classic-level / Chrome markers).
 */
export async function isLevelDbDir(dir: string): Promise<boolean> {
  let entries: string[];
  try {
    entries = await readdir(dir);
  } catch {
    return false;
  }
  let hasLogOrLdb = false;
  let hasCurrent = false;
  let hasLock = false;
  for (const e of entries) {
    if (/\.(log|ldb)$/i.test(e)) hasLogOrLdb = true;
    if (e === "CURRENT") hasCurrent = true;
    if (e === "LOCK") hasLock = true;
  }
  return hasLogOrLdb || (hasCurrent && hasLock);
}

/** Bounded search for the Chromium profile fingerprint (see detect.ts header). */
async function hasChromiumFingerprint(dir: string, depth: number): Promise<boolean> {
  if (depth > 4) return false;
  let entries;
  try {
    entries = await readdir(dir, { withFileTypes: true });
  } catch {
    return false;
  }
  for (const ent of entries) {
    if (!ent.isDirectory()) continue;
    if (CHROMIUM_MARKERS.has(ent.name)) return true;
    if (WALK_SKIP_DIRS.has(ent.name)) continue;
    if (await hasChromiumFingerprint(join(dir, ent.name), depth + 1)) return true;
  }
  return false;
}

/**
 * A file collected during a generic directory walk, with its detected type.
 */
export interface CollectedArtifact {
  path: string;
  type: ArtifactType;
}

/**
 * Walk a "mixed" directory and collect every recognizable artifact file:
 * shell-history names, clipman JSON, any file under a clipboard-ish directory,
 * export-shaped .csv/.json/.html files, SQLite stores and LevelDB directories.
 * Each collected file is typed through {@link detectFileType}; LevelDB
 * directories are typed "browser". Files under clipboard-ish directories are
 * always typed "clipboard" (detect.ts rule 2), so nothing clipboard-ish is
 * dropped as unknown here.
 *
 * Caps (documented): depth 10, 5000 collected entries, skipping
 * node_modules/.git/dist/build/__pycache__. Files are only read for a 4 KiB
 * head during sniffing.
 */
export async function collectKnownArtifacts(
  dir: string,
  opts: { maxDepth?: number; maxFiles?: number } = {}
): Promise<CollectedArtifact[]> {
  const maxDepth = opts.maxDepth ?? 10;
  const maxFiles = opts.maxFiles ?? 5000;
  const collected: CollectedArtifact[] = [];

  const walk = async (current: string, depth: number): Promise<void> => {
    if (depth > maxDepth || collected.length >= maxFiles) return;
    let entries;
    try {
      entries = await readdir(current, { withFileTypes: true });
    } catch {
      return;
    }
    for (const ent of entries) {
      if (collected.length >= maxFiles) return;
      const full = join(current, ent.name);
      if (ent.isDirectory()) {
        if (WALK_SKIP_DIRS.has(ent.name)) continue;
        if (await isLevelDbDir(full)) {
          collected.push({ path: full, type: "browser" });
          continue; // do not descend into a LevelDB store
        }
        await walk(full, depth + 1);
        continue;
      }
      if (!ent.isFile()) continue;
      const name = ent.name;
      const ext = name.slice(name.lastIndexOf(".")).toLowerCase();
      const clipboardish = hasClipboardishParent(full);
      const byName = SHELL_HISTORY_NAMES.has(name) || CLIPMAN_JSON_RE.test(name);
      const byExt = COLLECT_EXTENSIONS.has(ext);
      if (!byName && !byExt && !clipboardish) continue;
      const head = await readHead(full, 4096);
      if (head === null) continue;
      const type = detectFileType(full, head);
      if (type !== "unknown") collected.push({ path: full, type });
    }
  };

  await walk(dir, 0);
  return collected;
}

/** Read at most `n` bytes from the start of a file; null when unreadable. */
export async function readHead(path: string, n: number): Promise<Buffer | null> {
  try {
    const handle = await open(path, "r");
    try {
      const buf = Buffer.alloc(n);
      const { bytesRead } = await handle.read(buf, 0, n, 0);
      return buf.subarray(0, bytesRead);
    } finally {
      await handle.close();
    }
  } catch {
    return null;
  }
}

/** Stat helper shared by the orchestrator: returns null when the path is missing. */
export async function statOrNull(path: string): Promise<{ isDirectory(): boolean } | null> {
  try {
    return await stat(path);
  } catch {
    return null;
  }
}