// Worker-thread verification core for brain-wallet cracking (brief D2).
//
// OFFLINE ONLY: no network calls. This module does two things (same split as
// src/seed-recover/passphrase-worker.ts):
//   1. Exports `verifyBrainWalletBatch`, the pure verification core shared by
//      the single-threaded and worker-thread paths (so both are identical).
//   2. When loaded as a Node `worker_threads` Worker, wires `parentPort` to
//      verify incoming candidate batches and post the result back.
//
// The candidates are candidate PASSPHRASES. A candidate is ONLY ever reported
// found when SHA256(candidate) → derived address actually matches the known
// address — the engine can never emit a false positive.

import { workerData, parentPort } from "node:worker_threads";

import { brainWalletKey, isKeyInRange, deriveBrainWalletAddresses } from "./brain-wallet.js";
import { matchesAddress } from "../seed-recover/derive.js";

/** Non-sensitive verification parameters for one batch of passphrase guesses. */
export interface BrainWalletBatchParams {
  /** The known address the passphrase must reproduce (verification oracle). */
  knownAddress: string;
  /** btc | eth — determines which address formats are derived. */
  coin: string;
}

export interface BrainWalletBatchResult {
  /** True iff at least one candidate passphrase derived the known address. */
  found: boolean;
  /** The matching passphrase, or null when nothing matched. */
  passphrase: string | null;
  /** Keys outside [1, n-1] skipped in this batch (expected ~0, p ~ 2^-128). */
  invalidKeysSkipped: number;
}

/**
 * Verify a batch of candidate passphrases: SHA256 → raw private key →
 * address derivation across every standard format → normalized comparison.
 * Returns the first match (if any) and counts out-of-range keys (skipped,
 * never fatal). Deterministic and side-effect free — the single correctness
 * core shared by the in-process and worker-thread paths.
 */
export function verifyBrainWalletBatch(
  candidates: string[],
  params: BrainWalletBatchParams
): BrainWalletBatchResult {
  let invalidKeysSkipped = 0;
  for (const candidate of candidates) {
    const key = brainWalletKey(candidate);
    // secp256k1 rejects scalars outside [1, n-1]; a SHA256 output lands there
    // with probability ~2^-128, but handle it cleanly instead of crashing.
    if (!isKeyInRange(key)) {
      invalidKeysSkipped += 1;
      continue;
    }
    for (const derived of deriveBrainWalletAddresses(key, params.coin)) {
      if (matchesAddress(derived.address, params.knownAddress, params.coin)) {
        return { found: true, passphrase: candidate, invalidKeysSkipped };
      }
    }
  }
  return { found: false, passphrase: null, invalidKeysSkipped };
}

// ---------------------------------------------------------------------------
// Worker-thread wiring (only active when this file is loaded as a Worker).
// ---------------------------------------------------------------------------

// The engine pool passes `{ workerData: { params } }`; unwrap explicitly (the
// src/crack/worker.ts form — NOT the seed-recover direct-cast form, which is
// the known latent wrap/cast mismatch documented in engine.ts).
interface WorkerData {
  params: BrainWalletBatchParams;
}

const data = workerData as WorkerData | undefined;
if (parentPort !== null && data !== undefined) {
  const params = data.params;
  parentPort.on("message", (message: { passphrases: string[] }) => {
    parentPort?.postMessage(verifyBrainWalletBatch(message.passphrases, params));
  });
}