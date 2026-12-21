export type JobStatus =
  | "queued" | "running" | "found" | "not-found" | "failed" | "cancelled" | "interrupted";

export interface JobProgress {
  examined?: number;
  valid?: number;
  verified?: number;
  elapsedMs?: number;
  /** Verified candidates so far (crack adapter). Counts only — never secrets. */
  candidatesTested?: number;
  /** Candidates tested so far (passphrase-crack/brain-crack adapters). */
  tested?: number;
}

export interface JobResultSummary {
  found: boolean;
  candidatesTested?: number;
  elapsedMs?: number;
  /** Candidates per second (crack). */
  throughput?: number;
  passwordRecovered?: boolean;
  mnemonicRecovered?: boolean;
  /** Passphrase recovered (passphrase-crack/brain-crack) — the value rides the vault. */
  passphraseRecovered?: boolean;
  /** Detected wallet type from the crack pre-flight detection. */
  walletType?: string;
  /** Pre-flight detection confidence, 0..1 (crack). */
  detected?: number;
  addresses?: string[];
  /** Coin the recovery targeted (recovery-suite jobs). */
  coin?: string;
  /** Oracle address — non-secret (recovery-suite jobs). */
  address?: string;
  /** Skipped out-of-range keys (brain-crack). */
  invalidKeysSkipped?: number;
  /** Secret hits found (artifacts job). */
  hitCount?: number;
  /** Files the artifacts scan covered (artifacts job). */
  scannedFileCount?: number;
  /** Wallet fragments carved (forensics job). */
  candidateCount?: number;
  /** Directory holding recovered/carved secret FILES (artifacts/forensics). */
  outputDir?: string;
  note?: string;
}

export interface JobRecord {
  jobId: string;
  capability: string;
  status: JobStatus;
  params: Record<string, unknown>;
  createdAt: string;
  updatedAt: string;
  progress?: JobProgress;
  result?: JobResultSummary;
  error?: string;
  secretAvailable: boolean;
}

export interface JobContext {
  jobId: string;
  sessionDir: string;
  /** Server-configured allowed roots; empty means "no restriction" (adapters may skip resolution). */
  allowedRoots: string[];
  params: Record<string, unknown>;
  emitProgress(p: JobProgress): void;
  emitResult(s: JobResultSummary): void;
  shouldCancel(): boolean;
  signalCancel(): void;
}

export interface JobOutcome {
  status: "found" | "not-found" | "failed" | "cancelled";
  summary: JobResultSummary;
  secret?: { name: string; value: string };
  error?: string;
}

export interface JobRunner {
  capability: string;
  run(ctx: JobContext): Promise<JobOutcome>;
}

export interface SseEvent {
  event: string;
  data: unknown;
}

export interface UiConfig {
  port: number;
  host: string;
  sessionDir: string;
  allowedRoots: string[];
  /**
   * Shared secret every /api/* route (except /api/health) and the terminal websocket require.
   * loadConfig() always sets one: UI_TOKEN, or a random per-boot value. `null` is the only way
   * to disable auth and exists for tests and embedding; the server entry refuses it.
   */
  token?: string | null;
  /** True when loadConfig generated the token (so the entry point may write it to the 0600 token file). */
  tokenGenerated?: boolean;
  /**
   * Opt-in (env UI_INJECT_TOKEN=1): embed the token in the SPA shell as a <meta> tag. Off by default because
   * the shell is served without auth, so any local process could read the token from GET / and sidestep the
   * owner-only token file. Never applied on a non-loopback bind or for a foreign Host.
   */
  injectToken?: boolean;
  /** Extra accepted Host header values (env UI_ALLOWED_HOSTS, comma separated), e.g. a reverse-proxy name. */
  allowedHosts?: string[];
  /** Optional second token accepted only on /api/agent-ops/* (env AGENT_OPS_TOKEN), for bridge clients. */
  bridgeToken?: string;
  clientDir: string;
  /** Wall-clock budget for a sync command before a 504 (env SYNC_TIMEOUT_MS; default 30000). */
  syncTimeoutMs?: number;
}
