// The artifacts module's public surface — `recover artifacts` (deliverable F).
//
// OFFLINE ONLY. Scans secret-bearing artifacts on the local machine (Chromium
// browser profiles, clipboard-history stores, shell history, password-manager
// exports, note databases) for BIP-39 mnemonics and raw private keys, REUSING
// deliverable E's scanners (src/forensics/mnemonic-scanner.ts, key-scanner.ts)
// as the detection layer. No crypto or wordlist logic is duplicated here.
//
// Sub-scanners (src/artifacts/):
//   browser.ts           : scanBrowserArtifact()  — LevelDB stores under profiles
//   clipboard.ts         : scanClipboardArtifact() — clipman JSON / CopyQ
//   shell.ts             : scanShellArtifact()     — bash/zsh/fish/PSReadline history
//   exports.ts           : scanExportsArtifact()   — Bitwarden/KeePassXC/1Password exports
//   notes.ts             : scanNotesArtifact()     — Apple/Samsung Notes SQLite
//   artifact-scanner.ts  : scanArtifacts()         — the orchestrator the CLI drives
//   detect.ts            : detectFileType() / detectDirType() / collectKnownArtifacts()

export {
  scanArtifacts,
  writeArtifactSecrets,
  VALID_FILTERS,
  DEFAULT_MAX_FILE_BYTES,
  type ScanArtifactsOptions,
} from "./artifact-scanner.js";

export {
  scanBrowserArtifact,
  type BrowserScanResult,
  type BrowserScanOptions,
} from "./browser.js";
export {
  scanClipboardArtifact,
  type ClipboardScanResult,
} from "./clipboard.js";
export { scanShellArtifact, type ShellScanResult } from "./shell.js";
export { scanExportsArtifact, type ExportsScanResult } from "./exports.js";
export { scanNotesArtifact, type NotesScanResult } from "./notes.js";

export {
  detectFileType,
  detectDirType,
  collectKnownArtifacts,
  hasClipboardishParent,
  isLevelDbDir,
  readHead,
  SHELL_HISTORY_NAMES,
  type DirDetection,
  type CollectedArtifact,
} from "./detect.js";

export {
  parseCsv,
  walkJsonStrings,
  rawScanBuffer,
  scanJsonLeaves,
  scanCsvRows,
  isSqliteFile,
  SQLITE_MAGIC,
  slugifyBasename,
  type JsonStringLeaf,
} from "./utils.js";

export type {
  ArtifactType,
  ArtifactFilter,
  ArtifactHit,
  ArtifactHitBase,
  ArtifactMnemonicHit,
  ArtifactKeyHit,
  SkippedPath,
  ArtifactScanReport,
} from "./types.js";
