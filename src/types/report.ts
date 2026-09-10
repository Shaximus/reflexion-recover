// Recovery report types — guide §5.8. The report is the client deliverable.
// Sensitive material (mnemonic, private keys) is ENCRYPTED behind a client-chosen
// password in the final report, NOT stored in plaintext.

export interface RecoveryReport {
  sessionId: string;
  generatedAt: string;
  clientAlias: string;
  walletType: string;
  /** On-chain address the recovery was verified against (provided by client, not queried). */
  verifiedAddress: string | null;
  status: "recovered" | "not_recovered" | "in_progress";
  /** Non-technical summary for the client. */
  executiveSummary: string;
  methodology: string;
  /** Verification proof: derived address matches client-provided address. */
  verificationProof: string | null;
  /** Recovered credentials — ENCRYPTED in the final report. Never plaintext. */
  recoveredCredentials: EncryptedCredentials | null;
  recommendations: string[];
  /** Fee calculation: percentage of recovered value. */
  feeCalculation: {
    recoveredValue: number | null;
    percentage: number;
    minimumFee: number;
    totalFee: number;
  };
  /** Audit trail metadata. */
  auditTrail: {
    startTime: string;
    endTime: string;
    candidatesTested: number;
    throughput: number;
    elapsedMs: number;
  };
}

export interface EncryptedCredentials {
  /** Password the client chose to protect the report (distinct from the cracked password). */
  protectionPassword: string;
  /** AES-256-CBC / GCM-encrypted payload. */
  ciphertext: string;
  salt: string;
  iv: string;
  /** SHA-256 of the ciphertext for integrity. */
  integrityHash: string;
}
