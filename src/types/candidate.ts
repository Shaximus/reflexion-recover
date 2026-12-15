// Candidate generator types — guide §5.5.

/**
 * A single mutation rule that maps one token to zero or more candidate tokens.
 * Rules are composable and applied in priority order.
 */
export interface MutationRule {
  name: string;
  apply(token: string): string[];
}

/** Options for a single cracking run. Matches guide §5.6. */
export interface CrackOptions {
  walletFile: string;
  profileFile: string;
  workers: number;
  batchSize: number;
  maxCandidates: number;
  checkpointInterval: number;
  resumeFrom: string | null;
  /**
   * Allow the GPU (hashcat) fast-path. Defaults to true — the engine only
   * skips the GPU path when this is explicitly false (`--no-gpu`). The GPU
   * path is purely additive: a hashcat miss always falls through to CPU
   * verification of the same candidates.
   */
  gpu?: boolean;
}

export interface CrackResult {
  found: boolean;
  password: string | null;
  candidatesTested: number;
  elapsedMs: number;
  throughput: number; // candidates/second
}

/**
 * The candidate generator MUST be an async generator — never materialize the full
 * list in memory. For a 50-token profile the search space can exceed billions.
 */
export type CandidateGenerator = AsyncGenerator<string>;

/**
 * A constraint filter applied to every generated candidate before verification.
 * A candidate failing a filter is skipped (never verified) — keeps the space bounded.
 */
export type CandidateFilter = (candidate: string) => boolean;
