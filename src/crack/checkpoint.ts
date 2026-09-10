// Checkpoint persistence + resume for the cracker.
//
// OFFLINE ONLY: this module performs NO network calls.
//
// A checkpoint records how many candidates have already been verified so a
// run can be resumed later without re-verifying them. The engine advances the
// candidate generator past the already-tested prefix (discarding, not
// re-verifying) and continues.

import { existsSync, readFileSync, writeFileSync } from "node:fs";

export interface Checkpoint {
  /** Candidates already verified (the resume offset into the generator). */
  candidatesTested: number;
  /** The profile that produced the candidates (integrity guard). */
  profileFile: string;
  /** The wallet file being cracked (integrity guard). */
  walletFile: string;
  /** ISO timestamp of the last write. */
  updatedAt: string;
  /** True once the run finished (found or exhausted). */
  done: boolean;
}

/** Read a checkpoint from disk, or null if it is missing / unreadable. */
export function readCheckpoint(path: string): Checkpoint | null {
  try {
    if (!existsSync(path)) return null;
    const parsed = JSON.parse(readFileSync(path, "utf8")) as Partial<Checkpoint>;
    if (
      typeof parsed.candidatesTested !== "number" ||
      !Number.isFinite(parsed.candidatesTested)
    ) {
      return null;
    }
    return {
      candidatesTested: parsed.candidatesTested,
      profileFile: typeof parsed.profileFile === "string" ? parsed.profileFile : "",
      walletFile: typeof parsed.walletFile === "string" ? parsed.walletFile : "",
      updatedAt: typeof parsed.updatedAt === "string" ? parsed.updatedAt : "",
      done: parsed.done === true,
    };
  } catch {
    return null;
  }
}

/** Persist a checkpoint to disk. Best-effort; failures never break a run. */
export function writeCheckpoint(path: string, checkpoint: Checkpoint): void {
  try {
    writeFileSync(path, JSON.stringify(checkpoint, null, 2));
  } catch {
    // Checkpointing is an optimization; a write failure must not abort the run.
  }
}

/** Default checkpoint location derived from the wallet file path. */
export function defaultCheckpointPath(walletFile: string): string {
  return `${walletFile}.crack-checkpoint.json`;
}
