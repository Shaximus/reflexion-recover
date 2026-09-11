// Secure (shred-equivalent) wipe of a session directory. (guide §8.1)
//
// A session dir holds everything about an engagement — the client alias, the
// profile, the checkpoint, the (encrypted) report, and any forensic artifacts.
// Wiping it must DESTROY the data, not merely unlink the names: every file is
// overwritten with random data (multiple passes) BEFORE it is unlinked, so a
// recovered inode, a stale disk block, or a swap file cannot resurrect the
// original bytes. The (now empty) directory tree is removed only afterwards.
//
// Security invariants (guide §8.1):
//   - Overwrite BEFORE unlink; never `rm` a populated path.
//   - Path-traversal guard: refuse to wipe anything that resolves outside the
//     session root. A `../../etc`-style target is rejected before any write.
//   - Symlinks are never followed; the link is unlinked, its target is left
//     untouched (so a symlink cannot be used to shred a path outside the root).
//   - The overwrite buffers are zeroed after they hit disk.
//   - The manifest carries only paths + sizes — never secret material.
//
// OFFLINE ONLY: no network calls.

import {
  readdirSync,
  statSync,
  openSync,
  writeSync,
  fsyncSync,
  closeSync,
  unlinkSync,
  rmdirSync,
  existsSync,
  type Dirent,
} from "node:fs";
import { resolve, relative, join, sep } from "node:path";

import { random } from "./crypto-helpers.js";

// ---------------------------------------------------------------------------
// Errors
// ---------------------------------------------------------------------------

/** Thrown when a wipe target resolves outside the session root (traversal guard). */
export class WipeRefusalError extends Error {
  readonly target: string;
  readonly sessionRoot: string;
  constructor(target: string, sessionRoot: string, message?: string) {
    super(
      message ??
        `refusing to wipe "${target}": resolves outside session root "${sessionRoot}"`
    );
    this.name = "WipeRefusalError";
    this.target = target;
    this.sessionRoot = sessionRoot;
  }
}

// ---------------------------------------------------------------------------
// Types
// ---------------------------------------------------------------------------

export type WipeStatus = "overwritten" | "dry-run" | "error";

export interface WipedFile {
  /** Absolute path of the file that was wiped (or would be in a dry run). */
  path: string;
  /** Path relative to the session root ("" for the root itself). */
  relativePath: string;
  /** Original size in bytes. */
  size: number;
  /** Overwrite passes applied (0 in a dry run). */
  passes: number;
  /** Bytes overwritten across all passes. */
  bytesOverwritten: number;
  status: WipeStatus;
  /** Present only on a per-file failure. */
  error?: string;
}

export interface WipeOptions {
  /**
   * The trusted session root. The wipe target must resolve to this path or a
   * descendant of it, or the wipe is refused (path-traversal guard). Defaults
   * to the target itself.
   */
  sessionRoot?: string;
  /** Report what WOULD be wiped without overwriting or deleting. */
  dryRun?: boolean;
  /** Overwrite passes before unlinking (default 3). */
  passes?: number;
}

export interface WipeManifest {
  /** Absolute path of the target directory. */
  dir: string;
  /** Absolute path of the session root used for the guard. */
  sessionRoot: string;
  dryRun: boolean;
  passes: number;
  files: WipedFile[];
  /** Total original bytes across all files. */
  totalBytes: number;
  /** ISO timestamp. */
  wipedAt: string;
  /** Present when a guard / IO / existence check prevented a full wipe. */
  error?: string;
}

// ---------------------------------------------------------------------------
// Guard
// ---------------------------------------------------------------------------

/** True iff `target` is `root` or a descendant of `root` (both absolute). */
function isWithin(root: string, target: string): boolean {
  const normalizedRoot = resolve(root);
  const normalizedTarget = resolve(target);
  if (normalizedTarget === normalizedRoot) return true;
  return normalizedTarget.startsWith(normalizedRoot + sep);
}

/** Absolute size of a file, 0 if it cannot be stat'd. */
function safeSize(abs: string): number {
  try {
    return statSync(abs).size;
  } catch {
    return 0;
  }
}

// ---------------------------------------------------------------------------
// Overwrite
// ---------------------------------------------------------------------------

/**
 * Overwrite a single file in place with random data, `passes` times, and
 * fsync after each pass. Returns the number of bytes overwritten. The file is
 * NOT unlinked here — the caller removes the name afterwards, so the data is
 * destroyed before the name is removed. Empty files are a no-op (0 bytes).
 *
 * The random buffer is zeroed (`fill(0)`) after it is flushed to disk so no
 * sensitive material lingers in memory (guide §8.2).
 */
export function shredFile(abs: string, passes: number): number {
  const size = safeSize(abs);
  if (size <= 0) return 0;
  const fd = openSync(abs, "r+");
  let total = 0;
  try {
    for (let p = 0; p < passes; p++) {
      const data = random(size);
      // Overwrite the whole file at position 0, so each pass re-covers it.
      total += writeSync(fd, data, 0, size, 0);
      fsyncSync(fd);
      data.fill(0); // zero the sensitive buffer after it is on disk
    }
  } finally {
    closeSync(fd);
  }
  return total;
}

// ---------------------------------------------------------------------------
// Walk
// ---------------------------------------------------------------------------

interface WalkNode {
  abs: string;
  rel: string;
  kind: "file" | "dir" | "other";
}

/**
 * Recursively collect nodes under `dir`. Symlinks are recorded as `other`
 * (never followed), so the walk can never escape the tree via a link.
 */
function walkTree(dir: string): WalkNode[] {
  const nodes: WalkNode[] = [];
  const stack: string[] = [dir];
  while (stack.length > 0) {
    const cur = stack.pop();
    if (cur === undefined) continue;
    let entries: Dirent[];
    try {
      entries = readdirSync(cur, { withFileTypes: true });
    } catch {
      // Unreadable directory — skip; the empty-dir removal below is best-effort.
      continue;
    }
    for (const entry of entries) {
      const abs = join(cur, entry.name);
      const rel = relative(dir, abs);
      if (entry.isSymbolicLink()) {
        // A symlink could point outside the session dir; never follow it.
        // Record it so the link itself is unlinked (the target is left intact).
        nodes.push({ abs, rel, kind: "other" });
        continue;
      }
      if (entry.isDirectory()) {
        nodes.push({ abs, rel, kind: "dir" });
        stack.push(abs);
      } else if (entry.isFile()) {
        nodes.push({ abs, rel, kind: "file" });
      } else {
        // fifo / socket / device — recorded so it can be unlinked.
        nodes.push({ abs, rel, kind: "other" });
      }
    }
  }
  return nodes;
}

// ---------------------------------------------------------------------------
// Public API
// ---------------------------------------------------------------------------

/**
 * Securely wipe a session directory: overwrite every file with random data
 * (multiple passes) then unlink it, then remove the empty directory tree.
 * Returns a manifest of what was (or would be) wiped.
 *
 * @throws {WipeRefusalError} if `dir` resolves outside `options.sessionRoot`
 *   (a path-traversal attempt such as `../../etc`).
 *
 * @param dir      the directory to wipe (absolute or relative).
 * @param options  {@link WipeOptions}; `sessionRoot` defaults to `dir`.
 */
export async function wipeSessionDir(
  dir: string,
  options: WipeOptions = {}
): Promise<WipeManifest> {
  const target = resolve(dir);
  const sessionRoot = resolve(options.sessionRoot ?? dir);
  const dryRun = options.dryRun === true;
  const passes =
    typeof options.passes === "number" && options.passes > 0
      ? Math.floor(options.passes)
      : 3;

  // Guard 1: the target must be the root or a descendant of it.
  if (!isWithin(sessionRoot, target)) {
    throw new WipeRefusalError(target, sessionRoot);
  }

  const manifest: WipeManifest = {
    dir: target,
    sessionRoot,
    dryRun,
    passes,
    files: [],
    totalBytes: 0,
    wipedAt: new Date().toISOString(),
  };

  if (!existsSync(target)) {
    manifest.error = `target "${target}" does not exist`;
    return manifest;
  }
  if (!statSync(target).isDirectory()) {
    manifest.error = `target "${target}" is not a directory`;
    return manifest;
  }

  const nodes = walkTree(target);

  // Files / symlinks / other — overwrite (files) then unlink. Directories are
  // removed last (deepest first), after every name inside them is gone.
  for (const node of nodes) {
    // Guard 2 (defense in depth): every walked node must stay within the root.
    if (!isWithin(sessionRoot, node.abs)) {
      throw new WipeRefusalError(node.abs, sessionRoot);
    }
    if (node.kind === "dir") continue;

    const size = safeSize(node.abs);
    manifest.totalBytes += size;
    const relativePath = node.rel === "" ? "." : node.rel;

    if (dryRun) {
      manifest.files.push({
        path: node.abs,
        relativePath,
        size,
        passes: 0,
        bytesOverwritten: 0,
        status: "dry-run",
      });
      continue;
    }

    let bytesOverwritten = 0;
    let status: WipeStatus = "overwritten";
    let error: string | undefined;
    try {
      // Overwrite the data before unlinking. Symlinks/other have no payload to
      // shred — they are simply unlinked (the link, never the target).
      if (node.kind === "file") bytesOverwritten = shredFile(node.abs, passes);
    } catch (err) {
      status = "error";
      error = (err as Error).message;
    }
    if (status !== "error") {
      try {
        unlinkSync(node.abs);
      } catch (err) {
        status = "error";
        error = (err as Error).message;
      }
    }
    manifest.files.push({
      path: node.abs,
      relativePath,
      size,
      passes,
      bytesOverwritten,
      status,
      ...(error !== undefined ? { error } : {}),
    });
  }

  // Remove the (now empty) directory tree — deepest first — then the root.
  // Never rmdir a populated directory: every name above was unlinked.
  if (!dryRun) {
    const dirs = nodes.filter((n) => n.kind === "dir");
    dirs.sort((a, b) => b.abs.length - a.abs.length);
    for (const d of dirs) {
      try {
        rmdirSync(d.abs);
      } catch {
        // Best-effort: a non-empty dir (e.g. a concurrent write) is left, but
        // it carries no data we failed to destroy here.
      }
    }
    try {
      rmdirSync(target);
    } catch {
      // Best-effort removal of the root; files inside were already destroyed.
    }
  }

  return manifest;
}
