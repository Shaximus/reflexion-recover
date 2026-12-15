// The BIP-39 passphrase (25th word) cracking engine (brief B2).
//
// OFFLINE ONLY: this module performs NO network calls anywhere.
//
// The user's mnemonic is CORRECT but carries a forgotten BIP-39 passphrase.
// The passphrase is a password: it is cracked with the existing profile +
// candidate-generator infrastructure (src/candidates/generator.ts — same
// mutation rules apply). Per candidate:
//   1. mnemonicToSeedSync(mnemonic, candidate) — PBKDF2-HMAC-SHA512, 2048 iters
//   2. deriveAddresses(seed, coin, addressCount)
//   3. normalized comparison against the known address
//
// Verification uses the SAME guarded worker pool pattern as the crack engine
// (src/crack/engine.ts) and seed-recover (src/seed-recover/engine.ts): the
// pool is built only when a sibling worker
// script exists; any worker error degrades that batch to in-process
// verification — parallelism never sacrifices correctness. (tsup does not
// emit worker scripts today, so the pool degrades to in-process in dist/.)
//
// TODO(future): the PBKDF2 bottleneck (2048 iterations of HMAC-SHA512 per
// candidate) is GPU-acceleratable (hashcat BIP-39 modes); the BIP-32 address
// derivation chain is not. The --no-gpu flag is accepted for that future work;
// today passphrase cracking is CPU-only.

import { existsSync, readFileSync } from "node:fs";
import { cpus } from "node:os";
import { Worker } from "node:worker_threads";
import { fileURLToPath } from "node:url";
import { dirname, join } from "node:path";

import { validateMnemonic } from "bip39";

import { generateCandidates } from "../candidates/generator.js";
import { validateCoin } from "./derive.js";
import {
  verifyPassphraseBatch,
  type PassphraseBatchParams,
  type PassphraseBatchResult,
} from "./passphrase-worker.js";
import { yieldToEventLoop } from "../utils/yield-loop.js";

import type { PasswordProfile } from "../types/profile.js";

/**
 * Address indices derived per path BY DEFAULT: 1.
 *
 * Justification: PBKDF2 is paid once per candidate, but every additional
 * address index costs a full BIP-32 derivation chain (5 secp256k1 scalar
 * multiplications for cosmos/btc). The overwhelming majority of recoveries
 * target a wallet's FIRST address (index 0), which count=1 covers on every
 * path; the --addresses <n> CLI option lets the user raise it when they know
 * the address lives at a higher index.
 */
export const DEFAULT_ADDRESS_COUNT = 1;

/** Candidate passphrases verified per pool dispatch / in-process batch. */
export const DEFAULT_BATCH_SIZE = 1000;

export interface PassphraseCrackOptions {
  /** The correct BIP-39 mnemonic (secret — never logged or written). */
  mnemonic: string;
  /** The known address the passphrase must reproduce (verification oracle). */
  knownAddress: string;
  /** btc | eth | cosmos — determines the derivation paths. */
  coin: string;
  /** Path to the password profile JSON feeding the candidate generator. */
  profileFile: string;
  /** Address indices derived per path (default {@link DEFAULT_ADDRESS_COUNT}). */
  addressCount?: number;
  /** GPU flag; accepted for the future hashcat fast-path (see TODO above). */
  gpu?: boolean;
  /** Called after each verified batch with non-sensitive progress stats. */
  onProgress?: (progress: PassphraseCrackProgress) => void;
}

/** Non-sensitive progress snapshot (counts and timing only — never secrets). */
export interface PassphraseCrackProgress {
  /** Candidate passphrases fully derived + compared so far. */
  tested: number;
  elapsedMs: number;
}

export interface PassphraseCrackResult {
  found: boolean;
  /**
   * The recovered passphrase — ONLY on found:true. A secret: terminal-only
   * via logger.reportSecret; never write it to a file.
   */
  passphrase: string | null;
  /** Total candidate passphrases derived + compared. */
  candidatesTested: number;
  elapsedMs: number;
  /** Candidates per second (candidatesTested / elapsedMs). */
  throughput: number;
}

/** Load a PasswordProfile from a JSON file (same as the crack engine). */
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

/** Split `arr` into exactly `parts` contiguous slices (same as the crack engine). */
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
 * src/crack/engine.ts / src/seed-recover/engine.ts). The main process owns
 * the candidate generator and partitions each batch across the workers.
 *
 * A worker that errors resolves as `null` instead of `{ found: false }`, and
 * the ENGINE then re-verifies that batch in-process — a crashed worker can
 * never produce a false negative.
 */
class PassphraseWorkerPool {
  private readonly workers: Worker[];

  constructor(count: number, params: PassphraseBatchParams) {
    const workerUrl = join(dirname(fileURLToPath(import.meta.url)), "passphrase-worker.js");
    // The worker script is a sibling emitted alongside this module. If it is
    // absent (source-only / test runs, or a bundle that does not emit it),
    // throw so the caller degrades to in-process verification rather than
    // spawning workers that would error out.
    if (!existsSync(workerUrl)) {
      throw new Error(`passphrase-crack: worker script not found at ${workerUrl}`);
    }
    this.workers = [];
    for (let i = 0; i < count; i++) {
      this.workers.push(new Worker(workerUrl, { workerData: { params } }));
    }
  }

  private dispatchOne(worker: Worker, candidates: string[]): Promise<PassphraseBatchResult | null> {
    return new Promise<PassphraseBatchResult | null>((resolve) => {
      const cleanup = (): void => {
        worker.removeListener("message", onMessage);
        worker.removeListener("error", onError);
      };
      const onMessage = (data: unknown): void => {
        cleanup();
        resolve(data as PassphraseBatchResult);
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
  async dispatch(batch: string[]): Promise<PassphraseBatchResult | null> {
    const slices = chunk(batch, this.workers.length);
    const results = await Promise.all(
      this.workers.map((worker, index) => this.dispatchOne(worker, slices[index] ?? []))
    );
    let found = false;
    let passphrase: string | null = null;
    for (const result of results) {
      if (result === null) return null;
      if (result.found) {
        found = true;
        passphrase = result.passphrase;
      }
    }
    return { found, passphrase };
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
 * Crack a BIP-39 passphrase (25th word) against a known address: enumerate
 * candidate passphrases from the profile, run the PBKDF2 seed KDF + address
 * derivation + normalized comparison, and stop at the FIRST match. A result
 * is only ever `found: true` when a derived address actually matched.
 */
export async function crackPassphrase(
  options: PassphraseCrackOptions
): Promise<PassphraseCrackResult> {
  const startMs = Date.now();

  // 1. Fail-fast validation: coin, oracle address, address count, mnemonic.
  const coin = validateCoin(options.coin);
  if (options.knownAddress.trim().length === 0) {
    throw new Error("passphrase-crack: knownAddress is empty");
  }
  const addressCount = options.addressCount ?? DEFAULT_ADDRESS_COUNT;
  if (!Number.isInteger(addressCount) || addressCount < 1) {
    throw new Error(
      `passphrase-crack: addressCount must be a positive integer (got ${String(options.addressCount)})`
    );
  }

  // 2. The mnemonic must be valid BIP-39 BEFORE any candidate work — a typo'd
  //    phrase would silently produce a false "not found" (brief B3 case 3).
  const mnemonic = options.mnemonic
    .trim()
    .split(/\s+/)
    .filter((w) => w.length > 0)
    .join(" ");
  if (!validateMnemonic(mnemonic)) {
    throw new Error(
      "passphrase-crack: invalid BIP-39 mnemonic — a word is not in the English wordlist or the checksum does not match"
    );
  }

  // 3. Load the password profile (fail fast with a clear message).
  let profile: PasswordProfile;
  try {
    profile = loadProfile(options.profileFile);
  } catch (err) {
    throw new Error(
      `passphrase-crack: failed to load profile "${options.profileFile}": ${(err as Error).message}`
    );
  }

  // 4. Guarded worker pool (degrades to in-process; see PassphraseWorkerPool).
  const batchParams: PassphraseBatchParams = {
    mnemonic,
    knownAddress: options.knownAddress,
    coin,
    addressCount,
  };
  let pool: PassphraseWorkerPool | null = null;
  const workers = cpus().length || 1;
  if (workers > 1) {
    try {
      pool = new PassphraseWorkerPool(workers, batchParams);
    } catch {
      // Any failure to build the pool degrades to in-process verification.
      pool = null;
    }
  }

  let tested = 0;
  let found = false;
  let passphrase: string | null = null;

  try {
    // 5. Main loop: pull candidate passphrases in batches, derive + compare.
    const gen = generateCandidates(profile);
    for await (const batch of batches(gen, DEFAULT_BATCH_SIZE)) {
      let result: PassphraseBatchResult;
      if (pool !== null) {
        // null => a worker errored: degrade THIS batch to in-process (never
        // treat a crash as "no match").
        result = (await pool.dispatch(batch)) ?? verifyPassphraseBatch(batch, batchParams);
      } else {
        result = verifyPassphraseBatch(batch, batchParams);
      }

      tested += batch.length;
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
    elapsedMs,
    throughput: elapsedMs > 0 ? tested / (elapsedMs / 1000) : tested,
  };
}