// Worker-thread verification core for BIP-39 passphrase (25th word) cracking.
//
// OFFLINE ONLY: no network calls. This module does two things (same split as
// src/seed-recover/worker.ts):
//   1. Exports `verifyPassphraseBatch`, the pure verification core shared by
//      the single-threaded and worker-thread paths (so both are identical).
//   2. When loaded as a Node `worker_threads` Worker, wires `parentPort` to
//      verify incoming candidate batches and post the result back.
//
// The MNEMONIC is fixed (user-supplied, verified correct); the candidates are
// candidate PASSPHRASES. A candidate is ONLY ever reported found when
// PBKDF2(mnemonic, "mnemonic" + candidate) -> derived address actually
// matches the known address — the engine can never emit a false positive.

import { workerData, parentPort } from "node:worker_threads";
import { mnemonicToSeedSync } from "bip39";

import { deriveAddresses, matchesAddress } from "./derive.js";

/** Non-sensitive verification parameters for one batch of passphrase guesses. */
export interface PassphraseBatchParams {
  /** The FIXED, user-supplied mnemonic (secret — lives in memory only). */
  mnemonic: string;
  /** The known address the passphrase must reproduce (verification oracle). */
  knownAddress: string;
  /** btc | eth | cosmos — determines derivation paths. */
  coin: string;
  /** Address indices derived per path for each candidate. */
  addressCount: number;
}

export interface PassphraseBatchResult {
  /** True iff at least one candidate passphrase derived the known address. */
  found: boolean;
  /** The matching passphrase, or null when nothing matched. */
  passphrase: string | null;
}

/**
 * Verify a batch of candidate passphrases: PBKDF2-HMAC-SHA512 seed derivation
 * (mnemonicToSeedSync(mnemonic, candidate), 2048 iterations) + address
 * derivation + normalized comparison. Returns the first match (if any).
 * Deterministic and side-effect free — the single correctness core shared by
 * the in-process and worker-thread paths.
 */
export function verifyPassphraseBatch(
  candidates: string[],
  params: PassphraseBatchParams
): PassphraseBatchResult {
  for (const candidate of candidates) {
    const seed = mnemonicToSeedSync(params.mnemonic, candidate);
    for (const derived of deriveAddresses(seed, params.coin, params.addressCount)) {
      if (matchesAddress(derived.address, params.knownAddress, params.coin)) {
        return { found: true, passphrase: candidate };
      }
    }
  }
  return { found: false, passphrase: null };
}

// ---------------------------------------------------------------------------
// Worker-thread wiring (only active when this file is loaded as a Worker).
// ---------------------------------------------------------------------------

const data = workerData as PassphraseBatchParams | undefined;
if (parentPort !== null && data !== undefined) {
  const params = data;
  parentPort.on("message", (message: { passphrases: string[] }) => {
    parentPort?.postMessage(verifyPassphraseBatch(message.passphrases, params));
  });
}