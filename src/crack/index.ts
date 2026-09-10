// Public surface of the cracker module.
//
// OFFLINE ONLY: no network calls anywhere in this module.

export {
  crack,
  CrackEngine,
  normalizeOptions,
  type NormalizedCrackOptions,
} from "./engine.js";
export { ProgressRenderer, type ProgressSnapshot } from "./progress.js";
export {
  verifyBatch,
  buildPluginFromType,
  type BatchResult,
} from "./worker.js";
export {
  readCheckpoint,
  writeCheckpoint,
  defaultCheckpointPath,
  type Checkpoint,
} from "./checkpoint.js";
export {
  runHashcat,
  isHashcatAvailable,
  HASHCAT_MODES,
} from "./hashcat-bridge.js";
