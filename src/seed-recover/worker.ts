// Worker-thread verification core for seed recovery.
//
// OFFLINE ONLY: no network calls. This module does two things (same split as
// src/crack/worker.ts):
//   1. Exports `verifySeedBatch`, the pure verification core shared by the
//      single-threaded and worker-thread paths (so both are identical).
//   2. When loaded as a Node `worker_threads` Worker, wires `parentPort` to
//      verify incoming candidate batches and post the result back.
//
// Inputs are BIP-39 checksum-valid candidate phrases (the generator filters;
// see engine.ts). A candidate is ONLY ever reported found when a derived
// address matches the known address — the engine can never emit a false
// positive.

import { workerData, parentPort } from "node:worker_threads";
import { mnemonicToSeedSync } from "bip39";

import { deriveAddresses, matchesAddress } from "./derive.js";

/** Non-sensitive verification parameters (addresses, coin, passphrase). */
export interface SeedBatchParams {
  /** The known address to verify candidates against. */
  knownAddress: string;
  /** btc | eth | cosmos — determines derivation paths. */
  coin: string;
  /** BIP-39 passphrase (25th word); "" when none. */
  passphrase: string;
}

export interface SeedBatchResult {
  /** True iff at least one candidate derived the known address. */
  found: boolean;
  /** The matching candidate phrase, or null when nothing matched. */
  mnemonic: string | null;
}

/**
 * Verify a batch of checksum-valid candidate phrases: PBKDF2 seed derivation
 * (mnemonicToSeedSync) + address derivation + normalized comparison. Returns
 * the first match (if any). Deterministic and side-effect free — the single
 * correctness core shared by the in-process and worker-thread paths.
 */
export function verifySeedBatch(
  candidates: string[],
  params: SeedBatchParams
): SeedBatchResult {
  for (const candidate of candidates) {
    const seed = mnemonicToSeedSync(candidate, params.passphrase);
    for (const derived of deriveAddresses(seed, params.coin)) {
      if (matchesAddress(derived.address, params.knownAddress, params.coin)) {
        return { found: true, mnemonic: candidate };
      }
    }
  }
  return { found: false, mnemonic: null };
}

// ---------------------------------------------------------------------------
// Worker-thread wiring (only active when this file is loaded as a Worker).
// ---------------------------------------------------------------------------

const data = workerData as SeedBatchParams | undefined;
if (parentPort !== null && data !== undefined) {
  const params = data;
  parentPort.on("message", (message: { candidates: string[] }) => {
    parentPort?.postMessage(verifySeedBatch(message.candidates, params));
  });
}