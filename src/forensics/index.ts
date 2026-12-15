// The forensics module's public surface.
//
// OFFLINE ONLY. Re-exports the forensic helpers the CLI and tests consume:
//   - imager.ts          : imageFile()  — hash + copy a source into an image
//   - carver.ts          : carveWalletsFromImage()  — scan an image for wallets
//   - mnemonic-scanner.ts : scanForMnemonics()      — plaintext BIP-39 phrases
//   - key-scanner.ts     : scanForPrivateKeys()     — plaintext WIF / hex keys
//   - leveldb-extractor.ts : extractLevelDb()       — best-effort key→value read
//   - partition.ts       : detectPartitions() / mountReadOnly() — read-only mount
//   - snappy.ts          : best-effort Snappy raw-block decompressor

export {
  imageFile,
  sha256File,
  sha256Buffer,
  type ImageOptions,
  type ImageResult,
} from "./imager.js";

export {
  carveWalletsFromImage,
  type CarvedCandidate,
  type CarveResult,
  type CarveOptions,
  type MnemonicCarveHit,
  type KeyCarveHit,
} from "./carver.js";

export { scanForMnemonics, type MnemonicHit } from "./mnemonic-scanner.js";
export { scanForPrivateKeys, type KeyHit, type KeyFormat } from "./key-scanner.js";

export {
  extractLevelDb,
  type LevelDbPair,
  type LevelDbExtractResult,
  type LevelDbOptions,
} from "./leveldb-extractor.js";

export {
  detectPartitions,
  mountReadOnly,
  parseLsblk,
  type PartitionInfo,
  type DetectPartitionsOptions,
  type MountReadOnlyOptions,
  type MountCommand,
  type CommandRunner,
} from "./partition.js";

export { snappyDecompressRaw, trySnappy } from "./snappy.js";
