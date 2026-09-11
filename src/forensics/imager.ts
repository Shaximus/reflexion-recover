// Forensic imager — copy a source into a destination image and fingerprint it.
//
// OFFLINE ONLY: pure local file I/O + SHA-256. No network calls.
//
// The safety contract (guide §8 / global constraints):
//   - Never image a LIVE block/character device. Imaging a device means reading
//     the raw, mutable bytes of a source that can be carved from — the
//     preferred path is to operate on an already-produced image. A live device
//     is refused UNLESS the caller passes an explicit `allowLiveDevice` flag.
//   - The copy is READ-ONLY with respect to the source: the source is only ever
//     opened for reading. It is never written to, renamed, or truncated.
//   - SHA-256 of the OUTPUT is always computed and returned. With `verify` the
//     source and destination are hashed and compared (a round-trip check).

import { createHash } from "node:crypto";
import { statSync } from "node:fs";
import { copyFile, readFile, stat } from "node:fs/promises";
import { isAbsolute, resolve } from "node:path";

/** Options controlling how an image is produced. */
export interface ImageOptions {
  /**
   * When true, hash BOTH the source and the destination and compare them;
   * the returned `verified` reflects whether the round-trip matched. A mismatch
   * throws. Without it, only the destination hash is computed.
   */
  verify?: boolean;
  /**
   * Explicit opt-in to imaging a live block/character device. Without it,
   * imaging a device is refused (global constraint #3: never write to, and
   * here never image, a live source block device).
   */
  allowLiveDevice?: boolean;
}

/** The outcome of an imaging run — safe to inspect / assert. */
export interface ImageResult {
  source: string;
  dest: string;
  bytesCopied: number;
  /** SHA-256 (hex) of the destination image. */
  sha256: string;
  /** SHA-256 (hex) of the source, when computed (verify mode). */
  sourceSha256: string | null;
  /** True when `verify` was requested and the source/dest hashes matched. */
  verified: boolean;
}

/** Compute the SHA-256 (hex) of a whole file. */
export async function sha256File(path: string): Promise<string> {
  const data = await readFile(path);
  return createHash("sha256").update(data).digest("hex");
}

/** Compute the SHA-256 (hex) of an in-memory buffer. */
export function sha256Buffer(data: Buffer): string {
  return createHash("sha256").update(data).digest("hex");
}

/**
 * True if `path` looks like a live device we must not image by default.
 * This is a defensive heuristic — it inspects the inode (block/character
 * device) and the path (under /dev). It never touches the device.
 */
function looksLikeLiveDevice(path: string): boolean {
  const absolute = isAbsolute(path) ? path : resolve(process.cwd(), path);
  // Path heuristics for raw / partition / mapper / loop / disk devices.
  if (/^\/dev\//.test(absolute) || /[\\/]dev[\\/]/.test(absolute)) return true;
  if (/(^|\/)(sd|hd|nvme|vd|loop|mapper|disk|cd|sr)[a-z0-9]*(\d+)?$/.test(absolute)) {
    // Only the /dev-style matches are treated as devices; a bare filename is
    // not. Guard by requiring a slash-separated device-ish segment.
    if (/\/dev\//.test(absolute) || absolute.startsWith("/dev/")) return true;
  }

  // Inode check — a real block/character device reports isBlock/CharacterDevice.
  try {
    const st = statSync(absolute);
    if (st.isBlockDevice() || st.isCharacterDevice()) return true;
  } catch {
    // Missing path is handled by the copy itself; not a device.
  }
  return false;
}

/**
 * Copy a source file into a destination image and fingerprint the result.
 *
 * @param source  path to the source file/image to image.
 * @param dest    path to write the copy.
 * @param opts    { verify?, allowLiveDevice? }.
 *
 * Throws if `source` looks like a live device without `allowLiveDevice: true`.
 * The source is only ever opened for reading — it is never modified.
 */
export async function imageFile(
  source: string,
  dest: string,
  opts: ImageOptions = {}
): Promise<ImageResult> {
  if (looksLikeLiveDevice(source) && !opts.allowLiveDevice) {
    throw new Error(
      `Refusing to image live device "${source}". ` +
        "Prefer `--image <existing>`; pass allowLiveDevice:true to override."
    );
  }

  // Read-only copy: the source is never written to. copyFile opens src for read.
  await copyFile(source, dest);

  const destStat = await stat(dest);
  const destHash = await sha256File(dest);

  let sourceHash: string | null = null;
  let verified = false;
  if (opts.verify) {
    sourceHash = await sha256File(source);
    verified = sourceHash === destHash;
    if (!verified) {
      throw new Error(
        `imaging verify failed: source ${sourceHash} != dest ${destHash}`
      );
    }
  }

  return {
    source,
    dest,
    bytesCopied: destStat.size,
    sha256: destHash,
    sourceSha256: sourceHash,
    verified,
  };
}
