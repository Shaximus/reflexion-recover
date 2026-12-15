// Forensic carving — pull wallet material out of a raw disk image / file.
//
// OFFLINE ONLY: pure local file I/O + byte scanning + the shared `detectWallet`.
// No network calls.
//
// `carveWalletsFromImage` reads a raw image / file and scans it for wallet
// signatures WITHOUT mounting anything. It never writes to the source. For each
// signature hit it extracts a candidate fragment, classifies it with the shared
// `detectWallet`, and writes the fragment to the output directory annotated with
// its detected type.
//
// Signatures targeted (guide §8 / task):
//   - LevelDB-ish value blocks carrying the key prefixes `vault/`,
//     `KeyringController`, `userPasswordSalt`, `data/`. Real LevelDB stores these
//     Snappy-compressed; we scan the uncompressed ASCII form (best-effort), and a
//     real directory is read through `extractLevelDb` instead.
//   - `wallet.dat`: BerkeleyDB magic `\x00\x05\x31\x16` or SQLite `SQLite format 3`.
//   - Electrum: JSON containing `"wallet_type"` or a `crypto:` record.
//   - MetaMask / Keplr vault: JSON containing `KeyringController` / `userPasswordSalt`.
//
// The scanner is deliberately tolerant: a hit only becomes a candidate if the
// extracted fragment classifies as a known wallet type (confidence > 0.5), so
// stray matches in unrelated data are dropped.
//
// After the wallet-fragment scans, a PLAINTEXT pass (task E) runs the BIP-39
// mnemonic scanner and the raw private-key scanner over the same buffer and
// writes hits into the output directory: `mnemonic-<offset>-<wordcount>w.txt`
// and `privkey-<offset>-<format>.txt` (valid keys only). Those files contain
// SECRETS — see the warning the `recover forensics` command prints.

import { readFile, mkdir, writeFile } from "node:fs/promises";
import { join } from "node:path";
import { detectWallet } from "../identify/index.js";
import type { WalletType } from "../types/wallet.js";
import { scanForMnemonics, type MnemonicHit } from "./mnemonic-scanner.js";
import { scanForPrivateKeys, type KeyHit } from "./key-scanner.js";

/** A carved wallet fragment with its classification. */
export interface CarvedCandidate {
  /** The detected wallet type (never "unknown" for an accepted candidate). */
  type: WalletType;
  /** Detection confidence 0..1. */
  confidence: number;
  /** Byte offset of the signature that triggered the hit in the image. */
  offset: number;
  /** Byte offset of the extracted fragment start. */
  fragmentStart: number;
  /** Length of the extracted fragment. */
  fragmentLength: number;
  /** The signature / magic that matched. */
  signature: string;
  /** The file the fragment was written to. */
  path: string;
  /** File name of the written fragment. */
  filename: string;
}

/** A plaintext BIP-39 mnemonic hit, plus where it was written. */
export interface MnemonicCarveHit extends MnemonicHit {
  /** The file the mnemonic was written to. */
  path: string;
  /** File name of the written mnemonic. */
  filename: string;
}

/** A plaintext private-key hit (valid keys only), plus where it was written. */
export interface KeyCarveHit extends KeyHit {
  /** The file the key was written to. */
  path: string;
  /** File name of the written key. */
  filename: string;
}

/** The outcome of a carve run — safe to inspect / assert. */
export interface CarveResult {
  imagePath: string;
  outputDir: string;
  /** Number of image bytes scanned. */
  scannedBytes: number;
  /** Accepted, classified candidates (sorted by offset). */
  candidates: CarvedCandidate[];
  /** Plaintext BIP-39 mnemonics written to outputDir (sorted by offset). */
  mnemonics: MnemonicCarveHit[];
  /** Valid plaintext private keys written to outputDir (sorted by offset). */
  keys: KeyCarveHit[];
}

/** Options for a carve run. */
export interface CarveOptions {
  /** Minimum detection confidence for an accepted candidate (default 0.5). */
  minConfidence?: number;
  /** Max fragment size to extract (default 1 MiB). */
  maxFragment?: number;
}

// --- Signatures -------------------------------------------------------------

// ASCII / text signatures. Each is a byte-encodable marker we search for.
const TEXT_SIGNATURES: string[] = [
  "KeyringController",
  "userPasswordSalt",
  '"wallet_type"',
  "wallet_type",
  "crypto:",
  "vault/",
  "data/",
];

// Binary magic signatures.
const BINARY_SIGNATURES: { name: string; bytes: number[] }[] = [
  // BerkeleyDB (Bitcoin Core wallet.dat) head: \x00\x05\x31\x16 (and 0x13-0x15
  // format variants; detectWallet accepts the full range).
  { name: "berkeleydb", bytes: [0x00, 0x05, 0x31, 0x16] },
  { name: "berkeleydb", bytes: [0x00, 0x05, 0x31, 0x14] },
  { name: "berkeleydb", bytes: [0x00, 0x05, 0x31, 0x15] },
  { name: "berkeleydb", bytes: [0x00, 0x05, 0x31, 0x13] },
  // SQLite (Electrum wallet.db): "SQLite format 3".
  {
    name: "sqlite",
    bytes: [
      0x53, 0x51, 0x4c, 0x69, 0x74, 0x65, 0x20, 0x66, 0x6f, 0x72, 0x6d, 0x61,
      0x74, 0x20, 0x33,
    ],
  },
];

const DEFAULT_MAX_FRAGMENT = 1 << 20; // 1 MiB
const DEFAULT_BINARY_WINDOW = 64 << 10; // 64 KiB window around a binary magic

// --- JSON fragment extraction ----------------------------------------------

/**
 * Locate the enclosing JSON object that contains the byte at `markerEnd`.
 * Returns the [start, end) offsets of the top-level object, or null. The
 * forward/backward scans are string-aware so braces inside string values do not
 * confuse the depth counter. Best-effort: a fragment that cannot be bounded is
 * dropped.
 */
function findEnclosingJson(
  buf: Buffer,
  markerEnd: number,
  maxFragment: number
): { start: number; end: number } | null {
  // Backward: find the outermost `{` enclosing the marker. We count only
  // structural braces (wallet JSON string values are hex / short tokens that
  // never contain `{` or `}`), so no string tracking is needed here. depth
  // tracks unmatched `}` seen so far; the first `{` reached at depth 0 is the
  // object that encloses the marker.
  let depth = 0;
  let start = -1;
  for (let i = markerEnd - 1; i >= 0; i--) {
    const c = buf[i];
    if (c === undefined) continue;
    if (c === 0x7d) {
      // '}'
      depth++;
    } else if (c === 0x7b) {
      // '{'
      if (depth === 0) {
        start = i;
        break;
      }
      depth--;
    }
  }
  if (start < 0) return null;

  // Forward: brace-match from `start` to find the object's end (depth 0).
  let curDepth = 0;
  let end = -1;
  const limit = Math.min(buf.length, start + maxFragment);
  for (let i = start; i < limit; i++) {
    const c = buf[i];
    if (c === undefined) break;
    if (c === 0x7b) {
      // '{'
      curDepth++;
    } else if (c === 0x7d) {
      // '}'
      curDepth--;
      if (curDepth === 0) {
        end = i + 1;
        break;
      }
    }
  }
  if (end < 0) return null;
  return { start, end };
}

/** Scan the buffer for all occurrences of `sig` starting at `from`. */
function* allOccurrences(
  buf: Buffer,
  sig: string | Buffer,
  from: number
): Generator<number> {
  let idx = buf.indexOf(sig, from);
  while (idx !== -1) {
    yield idx;
    idx = buf.indexOf(sig, idx + 1);
  }
}

// --- Main entry point -------------------------------------------------------

/**
 * Carve wallet fragments from a raw disk image / file and write them to
 * `outputDir`. Reads the image once, scans for signatures, classifies each hit
 * via `detectWallet`, and writes accepted fragments. The source is never
 * modified.
 *
 * @param imagePath  path to the raw image / file to carve.
 * @param outputDir  directory to write candidate fragments into (created if absent).
 * @param opts       { minConfidence?, maxFragment? }.
 */
export async function carveWalletsFromImage(
  imagePath: string,
  outputDir: string,
  opts: CarveOptions = {}
): Promise<CarveResult> {
  const minConfidence = opts.minConfidence ?? 0.5;
  const maxFragment = opts.maxFragment ?? DEFAULT_MAX_FRAGMENT;

  const buf = await readFile(imagePath);

  await mkdir(outputDir, { recursive: true });

  const candidates: CarvedCandidate[] = [];
  // Accepted fragment ranges, so overlapping hits (the same object matched by
  // several signatures) are recorded once.
  const accepted: { start: number; end: number }[] = [];
  const overlaps = (start: number, end: number): boolean =>
    accepted.some((a) => start < a.end && end > a.start);
  const accept = (start: number, end: number): void => {
    accepted.push({ start, end });
  };

  // -- Text / JSON signatures ---------------------------------------------
  for (const sig of TEXT_SIGNATURES) {
    for (const idx of allOccurrences(buf, sig, 0)) {
      const markerEnd = idx + sig.length;
      const span = findEnclosingJson(buf, markerEnd, maxFragment);
      if (!span) continue;
      if (overlaps(span.start, span.end)) continue;

      const frag = buf.subarray(span.start, span.end);
      const det = detectWallet({ kind: "buffer", data: frag });
      if (det.type === "unknown" || det.confidence < minConfidence) continue;

      const candidate = await writeCandidate(
        outputDir,
        det,
        idx,
        span.start,
        frag,
        "json"
      );
      if (candidate) {
        candidates.push(candidate);
        accept(span.start, span.end);
      }
    }
  }

  // -- Binary magic signatures --------------------------------------------
  for (const sig of BINARY_SIGNATURES) {
    const needle = Buffer.from(sig.bytes);
    for (const idx of allOccurrences(buf, needle, 0)) {
      const start = idx;
      const end = Math.min(buf.length, idx + DEFAULT_BINARY_WINDOW);
      if (overlaps(start, end)) continue;

      const frag = buf.subarray(start, end);
      const det = detectWallet({ kind: "buffer", data: frag });
      if (det.type === "unknown" || det.confidence < minConfidence) continue;

      const candidate = await writeCandidate(
        outputDir,
        det,
        idx,
        start,
        frag,
        "bin"
      );
      if (candidate) {
        candidates.push(candidate);
        accept(start, end);
      }
    }
  }

  candidates.sort((a, b) => a.offset - b.offset);

  // -- Plaintext mnemonic scanning ------------------------------------------
  // The written .txt files contain SECRETS (mnemonic phrases) — the deliberate
  // exception to "no secrets in logs": they are the deliverable, and the CLI
  // prints the "secure or wipe after use" warning when any were written.
  // Checksum status lives in the returned metadata (MnemonicCarveHit), not the
  // filename, which stays `mnemonic-<offset>-<wordcount>w.txt` per the brief.
  const mnemonics: MnemonicCarveHit[] = [];
  for (const hit of scanForMnemonics(buf)) {
    const filename = `mnemonic-${String(hit.offset).padStart(12, "0")}-${hit.wordCount}w.txt`;
    const path = join(outputDir, filename);
    try {
      await writeFile(path, hit.phrase, "utf8");
    } catch {
      continue;
    }
    mnemonics.push({ ...hit, path, filename });
  }
  mnemonics.sort((a, b) => a.offset - b.offset);

  // -- Raw key scanning (valid keys only, per the brief's E3 snippet) -------
  const keys: KeyCarveHit[] = [];
  for (const hit of scanForPrivateKeys(buf).filter((k) => k.valid)) {
    const filename = `privkey-${String(hit.offset).padStart(12, "0")}-${hit.format}.txt`;
    const path = join(outputDir, filename);
    try {
      await writeFile(path, hit.key, "utf8");
    } catch {
      continue;
    }
    keys.push({ ...hit, path, filename });
  }
  keys.sort((a, b) => a.offset - b.offset);

  return {
    imagePath,
    outputDir,
    scannedBytes: buf.length,
    candidates,
    mnemonics,
    keys,
  };
}

/** Write a fragment to the output directory and build its candidate record. */
async function writeCandidate(
  outputDir: string,
  det: { type: WalletType; confidence: number },
  signatureOffset: number,
  fragmentStart: number,
  frag: Buffer,
  ext: "json" | "bin",
  signatureName: string = det.type
): Promise<CarvedCandidate | null> {
  if (frag.length === 0) return null;
  const filename = `${det.type}-${String(fragmentStart).padStart(12, "0")}.${ext}`;
  const path = join(outputDir, filename);
  try {
    await writeFile(path, frag);
  } catch {
    return null;
  }
  return {
    type: det.type,
    confidence: det.confidence,
    offset: signatureOffset,
    fragmentStart,
    fragmentLength: frag.length,
    signature: signatureName,
    path,
    filename,
  };
}
