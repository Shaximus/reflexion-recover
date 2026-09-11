// Report module: assemble + render the client recovery report (guide §5.8).
//
// OFFLINE ONLY. Re-exports the public surface of the report module.

export {
  generateReport,
  renderMarkdown,
  renderPdf,
  writeReport,
  calculateFee,
} from "./generator.js";
export type {
  ReportInput,
  RecoveredMaterial,
  RecoveryResult,
} from "./generator.js";

export {
  encryptCredentials,
  decryptCredentials,
  verifyPassword,
} from "./secure.js";
