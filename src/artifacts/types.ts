// Artifact-scanner shared types — the reporting contract for `recover artifacts`.
//
// OFFLINE ONLY. A hit mirrors the carver's CarveResult-style reporting: every
// hit carries the artifact type, the source path it came from, and a location
// (byte offset for raw scans; field path / row-column / leveldb key / line
// number for structured parses). Secret CONTENT travels in the hit fields and
// is written to --output-dir files — it never reaches log files.

import type { KeyFormat } from "../forensics/key-scanner.js";

/** The five artifact sub-scanners, plus "unknown" for unrecognized files. */
export type ArtifactType =
  | "browser"
  | "clipboard"
  | "shell"
  | "exports"
  | "notes"
  | "unknown";

/** Values accepted by the CLI `--type` filter. */
export type ArtifactFilter = Exclude<ArtifactType, "unknown"> | "all";

/** Fields every hit carries. */
export interface ArtifactHitBase {
  /** Which sub-scanner found the secret. */
  artifactType: ArtifactType;
  /** The scanned source file (absolute path). */
  sourcePath: string;
  /**
   * Human-readable location of the secret:
   *   raw scans            -> "offset <byte offset in the scanned buffer>"
   *   JSON field scans    -> "<json path> offset <n>" (n = offset in the field value)
   *   CSV cell scans      -> "row <n> column \"<header>\" offset <n>"
   *   leveldb raw scans   -> "<file name> offset <n>"
   *   leveldb structured  -> "leveldb key \"<key>\" offset <n>"
   *   shell history       -> "line <n>"
   */
  location: string;
  /**
   * Byte offset of the secret within the scanned buffer — the whole file for
   * raw scans, or the field/cell/value buffer for structured parses.
   */
  offset: number;
}

/** A BIP-39 mnemonic found in an artifact. */
export interface ArtifactMnemonicHit extends ArtifactHitBase {
  kind: "mnemonic";
  /** Canonical single-space-joined phrase (the secret). */
  phrase: string;
  /** 12 or 24. */
  wordCount: number;
  /** true when validateMnemonic(phrase) passes. */
  checksumValid: boolean;
}

/** A raw private key (WIF / hex) found in an artifact. */
export interface ArtifactKeyHit extends ArtifactHitBase {
  kind: "key";
  /** The WIF string or lowercase 64-hex key (the secret). */
  key: string;
  format: KeyFormat;
  /** WIF: checksum+version+range passed. Hex: secp256k1 range check only. */
  valid: boolean;
}

export type ArtifactHit = ArtifactMnemonicHit | ArtifactKeyHit;

/** A path the scanner declined to scan, with the reason. */
export interface SkippedPath {
  path: string;
  reason: string;
}

/** The outcome of a `recover artifacts` run — safe to inspect / assert. */
export interface ArtifactScanReport {
  /** The input paths, resolved to absolute paths. */
  inputPaths: string[];
  /** Every secret hit, in scan order. */
  hits: ArtifactHit[];
  /** Files whose bytes were actually scanned. */
  scannedFiles: string[];
  /** Total bytes scanned across scannedFiles. */
  scannedBytes: number;
  /** Paths / files declined, with reasons (filter mismatches, missing paths, oversize files). */
  skipped: SkippedPath[];
  /** Non-fatal notes from sub-scanners (e.g. classic-level unavailable, SQLite parse fallback). */
  warnings: string[];
  /** Secret files written under outputDir (empty when no outputDir was given). */
  writtenFiles: string[];
  /** The --output-dir value, when one was given. */
  outputDir?: string;
}
