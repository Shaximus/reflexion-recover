// The brain-wallet cracking engine (brief D2).
//
// OFFLINE ONLY: this module performs NO network calls anywhere.
//
// A brain wallet key is SHA256(passphrase, utf8) interpreted DIRECTLY as a
// secp256k1 private key — no KDF, no salt, no iterations. Candidate
// passphrases come from the existing profile + candidate generator
// (src/candidates/generator.ts — same infrastructure as passphrase-crack);
// per candidate:
//   1. brainWalletKey(candidate) = SHA256(candidate)
//   2. range-check the scalar into [1, n-1] (secp256k1 group order) — a
//      SHA256 output lands outside that range with probability ~2^-128, but
//      we skip and COUNT such keys instead of crashing.
//   3. derive addresses:
//        btc -> P2PKH from BOTH the uncompressed and compressed public key
//               (brain wallets are old — the famous examples are
//               uncompressed), plus P2WPKH and P2SH-P2WPKH from the
//               compressed key (bech32 requires compression). ONE point
//               multiplication per encoding; every format derives from that
//               same point (bitcoinjs-lib payments + tiny-secp256k1, the
//               same crypto stack as seed-recover/derive.ts).
//        eth -> ethers v6 SigningKey -> computeAddress(sk.publicKey).
//   4. normalized comparison against the known address (derive.ts).
//
// Verification uses the guarded worker pool pattern of
// src/crack/engine.ts / src/seed-recover/passphrase-engine.ts: the pool is
// built only when a sibling worker script exists; any worker error degrades
// that batch to in-process verification — parallelism never sacrifices
// correctness. (tsup does not emit worker scripts today, so the pool degrades
// to in-process in dist/.)
//
// KNOWN LATENT pool bugs inherited from the seed-recover precedent (documented,
// NOT fixed repo-wide here):
//   - workerData wrap/cast mismatch: the seed-recover pool passes
//     `{ workerData: { params } }` but its workers cast `workerData` straight
//     to the params interface. The brain-wallet worker unwraps correctly
//     (the src/crack/worker.ts form); the older engines keep their bug.
//   - dead-worker hang: if a worker exits WITHOUT emitting "error" or
//     "message", dispatchOne's promise never settles. Pre-existing in
//     src/crack/engine.ts and src/seed-recover/engine.ts; not re-fixed here.
//
// TODO(future): GPU acceleration via a custom hashcat pipeline — mode 1400
// (raw SHA256) only tests the hash, not the address derivation; the bottleneck
// is the secp256k1 point multiplication (~10,000/sec/core), which hashcat
// cannot do without a custom pipeline. CPU-only today; --no-gpu is an honest
// no-op (established precedent: seed-recover/passphrase-crack).

import { existsSync, readFileSync } from "node:fs";
import { cpus } from "node:os";
import { Worker } from "node:worker_threads";
import { fileURLToPath } from "node:url";
import { dirname, join } from "node:path";

import { generateCandidates } from "../candidates/generator.js";
import { matchesAddress, normalizeAddress } from "../seed-recover/derive.js";
import {
  verifyBrainWalletBatch,
  type BrainWalletBatchParams,
  type BrainWalletBatchResult,
} from "./brain-wallet-worker.js";
import { yieldToEventLoop } from "../utils/yield-loop.js";

import type { PasswordProfile } from "../types/profile.js";

/** Coins a brain wallet can be cracked for (brief D1: --coin <btc|eth>). */
export const BRAIN_WALLET_COINS = ["btc", "eth"] as const;
export type BrainWalletCoin = (typeof BRAIN_WALLET_COINS)[number];

/** Validate a coin against {@link BRAIN_WALLET_COINS}; throws on unknown. */
export function validateBrainWalletCoin(coin: string): BrainWalletCoin {
  if ((BRAIN_WALLET_COINS as readonly string[]).includes(coin)) {
    return coin as BrainWalletCoin;
  }
  throw new Error(
    `brain-crack: unsupported coin "${coin}" — supported: ${BRAIN_WALLET_COINS.join(", ")}`
  );
}

/** Candidate passphrases verified per pool dispatch / in-process batch. */
export const DEFAULT_BATCH_SIZE = 1000;

export interface BrainWalletCrackOptions {
  /** The known address the passphrase must reproduce (verification oracle). */
  knownAddress: string;
  /** btc | eth — determines which address formats are derived. */
  coin: string;
  /** Path to the password profile JSON feeding the candidate generator. */
  profileFile: string;
  /** GPU flag; accepted for the future hashcat pipeline (see TODO above). */
  gpu?: boolean;
  /** Called after each verified batch with non-sensitive progress stats. */
  onProgress?: (progress: BrainWalletCrackProgress) => void;
}

/** Non-sensitive progress snapshot (counts and timing only — never secrets). */
export interface BrainWalletCrackProgress {
  /** Candidate passphrases hashed + derived + compared so far. */
  tested: number;
  elapsedMs: number;
}

export interface BrainWalletCrackResult {
  found: boolean;
  /**
   * The recovered passphrase — ONLY on found:true. A secret: terminal-only
   * via logger.reportSecret; never write it to a file.
   */
  passphrase: string | null;
  /** Total candidate passphrases hashed + derived + compared. */
  candidatesTested: number;
  /** Keys outside [1, n-1] that were skipped (expected: ~0, p ~ 2^-128). */
  invalidKeysSkipped: number;
  elapsedMs: number;
  /** Candidates per second (candidatesTested / elapsedMs). */
  throughput: number;
}

/** Load a PasswordProfile from a JSON file (same as the passphrase engine). */
function loadProfile(path: string): PasswordProfile {
  const text = readFileSync(path, "utf8");
  return JSON.parse(text) as PasswordProfile;
}

/** Pull candidate passphrases from `gen` in batches of `size`. */
async function* batches(
  gen: AsyncGenerator<string>,
  size: number
): AsyncGenerator<string[]> {
  for (;;) {
    const batch: string[] = [];
    for (let i = 0; i < size; i++) {
      const next = await gen.next();
      if (next.done) break;
      batch.push(next.value);
    }
    if (batch.length === 0) return; // generator exhausted
    yield batch;
  }
}

/** Split `arr` into exactly `parts` contiguous slices (same as the passphrase engine). */
function chunk(arr: string[], parts: number): string[][] {
  if (parts <= 1 || arr.length === 0) return [arr];
  const size = Math.ceil(arr.length / parts);
  const out: string[][] = [];
  for (let i = 0; i < arr.length; i += size) {
    out.push(arr.slice(i, i + size));
  }
  while (out.length < parts) out.push([]);
  return out;
}

/**
 * A pool of `worker_threads` verifiers (guarded — EXACT pattern of
 * src/seed-recover/passphrase-engine.ts). The main process owns the
 * candidate generator and partitions each batch across the workers.
 *
 * A worker that errors resolves as `null` instead of `{ found: false }`, and
 * the ENGINE then re-verifies that batch in-process — a crashed worker can
 * never produce a false negative.
 */
class BrainWalletWorkerPool {
  private readonly workers: Worker[];

  constructor(count: number, params: BrainWalletBatchParams) {
    const workerUrl = join(dirname(fileURLToPath(import.meta.url)), "brain-wallet-worker.js");
    // The worker script is a sibling emitted alongside this module. If it is
    // absent (source-only / test runs, or a bundle that does not emit it),
    // throw so the caller degrades to in-process verification rather than
    // spawning workers that would error out.
    if (!existsSync(workerUrl)) {
      throw new Error(`brain-crack: worker script not found at ${workerUrl}`);
    }
    this.workers = [];
    for (let i = 0; i < count; i++) {
      this.workers.push(new Worker(workerUrl, { workerData: { params } }));
    }
  }

  private dispatchOne(worker: Worker, candidates: string[]): Promise<BrainWalletBatchResult | null> {
    return new Promise<BrainWalletBatchResult | null>((resolve) => {
      const cleanup = (): void => {
        worker.removeListener("message", onMessage);
        worker.removeListener("error", onError);
      };
      const onMessage = (data: unknown): void => {
        cleanup();
        resolve(data as BrainWalletBatchResult);
      };
      const onError = (): void => {
        // A crashed worker must not hang the run and must not silently drop
        // the batch: resolve null so the engine degrades to in-process.
        cleanup();
        resolve(null);
      };
      worker.on("message", onMessage);
      worker.on("error", onError);
      worker.postMessage({ passphrases: candidates });
    });
  }

  /** Verify one batch by partitioning it across the pool; null on worker error. */
  async dispatch(batch: string[]): Promise<BrainWalletBatchResult | null> {
    const slices = chunk(batch, this.workers.length);
    const results = await Promise.all(
      this.workers.map((worker, index) => this.dispatchOne(worker, slices[index] ?? []))
    );
    let found = false;
    let passphrase: string | null = null;
    let invalidKeysSkipped = 0;
    for (const result of results) {
      if (result === null) return null;
      invalidKeysSkipped += result.invalidKeysSkipped;
      if (result.found) {
        found = true;
        passphrase = result.passphrase;
      }
    }
    return { found, passphrase, invalidKeysSkipped };
  }

  /** Terminate every worker (called on found / completion / error). */
  terminateAll(): void {
    for (const worker of this.workers) {
      worker.removeAllListeners();
      void worker.terminate();
    }
  }
}

/**
 * Crack a brain wallet against a known address: enumerate candidate
 * passphrases from the profile, run SHA256 → private key → address
 * derivation → normalized comparison across every standard format, and stop
 * at the FIRST match. A result is only ever `found: true` when a derived
 * address actually matched.
 */
export async function crackBrainWallet(
  options: BrainWalletCrackOptions
): Promise<BrainWalletCrackResult> {
  const startMs = Date.now();

  // 1. Fail-fast validation: coin and oracle address.
  const coin = validateBrainWalletCoin(options.coin);
  if (options.knownAddress.trim().length === 0) {
    throw new Error("brain-crack: knownAddress is empty");
  }

  // 2. Load the password profile (fail fast with a clear message).
  let profile: PasswordProfile;
  try {
    profile = loadProfile(options.profileFile);
  } catch (err) {
    throw new Error(
      `brain-crack: failed to load profile "${options.profileFile}": ${(err as Error).message}`
    );
  }

  // 3. Guarded worker pool (degrades to in-process; see BrainWalletWorkerPool).
  const batchParams: BrainWalletBatchParams = {
    knownAddress: options.knownAddress,
    coin,
  };
  let pool: BrainWalletWorkerPool | null = null;
  const workers = cpus().length || 1;
  if (workers > 1) {
    try {
      pool = new BrainWalletWorkerPool(workers, batchParams);
    } catch {
      // Any failure to build the pool degrades to in-process verification.
      pool = null;
    }
  }

  let tested = 0;
  let invalidKeysSkipped = 0;
  let found = false;
  let passphrase: string | null = null;

  try {
    // 4. Main loop: pull candidate passphrases in batches, derive + compare.
    const gen = generateCandidates(profile);
    for await (const batch of batches(gen, DEFAULT_BATCH_SIZE)) {
      let result: BrainWalletBatchResult;
      if (pool !== null) {
        // null => a worker errored: degrade THIS batch to in-process (never
        // treat a crash as "no match").
        result = (await pool.dispatch(batch)) ?? verifyBrainWalletBatch(batch, batchParams);
      } else {
        result = verifyBrainWalletBatch(batch, batchParams);
      }

      tested += batch.length;
      invalidKeysSkipped += result.invalidKeysSkipped;
      if (result.found && result.passphrase !== null) {
        found = true;
        passphrase = result.passphrase;
        break;
      }

      options.onProgress?.({
        tested,
        elapsedMs: Date.now() - startMs,
      });

      // Yield to the event loop between batches so an embedder (the UI
      // server's SSE broadcaster) can flush progress writes while the run is
      // in flight; in-process verification would otherwise saturate the loop
      // and live counters would only arrive after the run ends.
      await yieldToEventLoop();
    }
  } finally {
    pool?.terminateAll();
  }

  const elapsedMs = Date.now() - startMs;
  return {
    found,
    passphrase,
    candidatesTested: tested,
    invalidKeysSkipped,
    elapsedMs,
    throughput: elapsedMs > 0 ? tested / (elapsedMs / 1000) : tested,
  };
}

// Re-exported for the CLI's FOUND display and the tests: normalized
// comparison, plus the crypto core (key + address derivation) from
// brain-wallet.ts.
export { matchesAddress, normalizeAddress };
export {
  brainWalletKey,
  isKeyInRange,
  deriveBrainWalletAddresses,
  type BrainWalletAddress,
} from "./brain-wallet.js";