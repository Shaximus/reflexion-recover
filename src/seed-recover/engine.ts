// The BIP-39 partial mnemonic recovery engine (brief A2).
//
// OFFLINE ONLY: this module performs NO network calls anywhere.
//
// A user has a 12/24-word BIP-39 mnemonic with 1-4 words unknown (marked "?"
// or listed via --positions) and a known address derived from it. The engine:
//   1. Parses the phrase, resolves the unknown positions.
//   2. Enumerates every wordlist combination at the unknown positions with an
//      ASYNC GENERATOR — never materializing the full candidate list. The
//      BIP-39 checksum filter (validateMnemonic) runs INSIDE the generator,
//      so candidates that can never validate are never yielded (~99.6% of
//      multi-unknown combinations fail the checksum and never reach PBKDF2).
//   3. Checksum-valid candidates go through the same GUARDED worker-pool
//      pattern as the crack engine (src/crack/engine.ts): PBKDF2 seed
//      derivation + address derivation + normalized comparison. Any worker
//      error degrades that batch to in-process verification — parallelism
//      never sacrifices correctness.
//   4. Stops at the FIRST address match and returns the mnemonic.
//
// TODO(future): the PBKDF2 bottleneck (2048 iterations of HMAC-SHA512 per
// candidate) is GPU-acceleratable (hashcat BIP-39 seed modes); the BIP-32
// address-derivation chain is not. The --no-gpu flag is accepted and plumbed
// through for that future work; today seed recovery is CPU-only.

import { existsSync } from "node:fs";
import { cpus } from "node:os";
import { Worker } from "node:worker_threads";
import { fileURLToPath } from "node:url";
import { dirname, join } from "node:path";

import { validateMnemonic, wordlists } from "bip39";

import { validateCoin } from "./derive.js";
import { verifySeedBatch, type SeedBatchParams, type SeedBatchResult } from "./worker.js";

/** Checksum-valid candidates verified per pool dispatch / in-process batch. */
export const DEFAULT_BATCH_SIZE = 1000;

/** More unknown positions than this and the search space is infeasible. */
const MAX_UNKNOWN_POSITIONS = 4;

/** BIP-39 accepts these word counts only. */
const VALID_WORD_COUNTS = [12, 15, 18, 21, 24];

/** The placeholder token marking an unknown word in a partial phrase. */
const UNKNOWN_TOKEN = "?";

/**
 * The BIP-39 English wordlist (2048 words) shipped with the `bip39` package.
 * Throws if it is unavailable — generation is meaningless without it.
 */
export function englishWordlist(): string[] {
  const wl = wordlists.english;
  if (wl === undefined || wl.length !== 2048) {
    throw new Error("seed-recover: bip39 English wordlist unavailable");
  }
  return wl;
}

export interface SeedRecoverOptions {
  /** Partial phrase; UNKNOWN_TOKEN ("?") marks unknown words. */
  phrase: string[];
  /** The known address the mnemonic must derive (verification oracle). */
  knownAddress: string;
  /** btc | eth | cosmos — determines the derivation paths. */
  coin: string;
  /** 1-indexed positions of unknown words; inferred from "?" markers if omitted. */
  positions?: number[];
  /** BIP-39 passphrase (25th word); "" when none. */
  passphrase?: string;
  /** GPU flag; accepted for the future hashcat fast-path (see TODO above). */
  gpu?: boolean;
  /** Cooperative cancellation: when it returns true, the main loop stops at the
   *  next batch boundary (UI job cancel). CLI never passes this. */
  shouldCancel?: () => boolean;
  /** Called after each batch is assembled with non-sensitive progress stats. */
  onProgress?: (progress: SeedRecoverProgress) => void;
}

/** Non-sensitive progress snapshot (counts and timing only — never secrets). */
export interface SeedRecoverProgress {
  /** Total wordlist combinations checksum-tested so far. */
  examined: number;
  /** Combinations that passed the BIP-39 checksum so far. */
  valid: number;
  /** Checksum-valid candidates fully derived + compared so far. */
  verified: number;
  elapsedMs: number;
}

export interface SeedRecoverResult {
  found: boolean;
  /** True when the run stopped early because shouldCancel() returned true. */
  cancelled: boolean;
  /** The recovered mnemonic — ONLY on found:true. Never write this to a file. */
  mnemonic: string | null;
  /** Total wordlist combinations checksum-tested (see SeedRecoverProgress). */
  candidatesTested: number;
  elapsedMs: number;
}

/** Generator-internal counters, shared by reference with the caller. */
export interface SeedRecoverStats {
  examined: number;
  valid: number;
}

/**
 * Candidate generator: enumerates every wordlist combination at the unknown
 * positions and yields ONLY phrases that pass the BIP-39 checksum. The
 * checksum filter lives HERE (inside the generator) so invalid candidates are
 * never yielded and never reach the expensive PBKDF2 stage. Unknown positions
 * are 0-indexed into `phrase`.
 *
 * Iterative odometer over `wordlist` (last unknown position varies fastest);
 * memory is O(positions), never O(2048^k).
 */
export async function* generateSeedCandidates(
  phrase: string[],
  unknownPositions: number[],
  wordlist: string[],
  stats?: SeedRecoverStats
): AsyncGenerator<string> {
  const n = unknownPositions.length;
  const total = wordlist.length ** n;
  const idx: number[] = new Array(n).fill(0);
  const assembled: string[] = phrase.slice();

  for (let count = 0; count < total; count++) {
    for (let j = 0; j < n; j++) {
      const pos = unknownPositions[j];
      const word = wordlist[idx[j] ?? 0];
      if (pos === undefined || word === undefined) continue;
      assembled[pos] = word;
    }
    const candidate = assembled.join(" ");
    if (stats !== undefined) stats.examined += 1;
    if (validateMnemonic(candidate, wordlist)) {
      if (stats !== undefined) stats.valid += 1;
      yield candidate;
    }
    // Increment the odometer; carry on overflow. All-overflow = `total` reached.
    let pos = n - 1;
    while (pos >= 0) {
      const cur = (idx[pos] ?? 0) + 1;
      if (cur < wordlist.length) {
        idx[pos] = cur;
        break;
      }
      idx[pos] = 0;
      pos -= 1;
    }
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
 * src/crack/engine.ts). The main process owns the candidate generator and
 * partitions each batch of checksum-valid candidates across the workers.
 *
 * Difference from the crack pool (strictly safer): a worker that errors
 * resolves as `null` instead of `{ found: false }`, and the ENGINE then
 * re-verifies that batch in-process. A crashed worker can therefore never
 * produce a false negative — parallelism never sacrifices correctness.
 */
class SeedWorkerPool {
  private readonly workers: Worker[];

  constructor(count: number, params: SeedBatchParams) {
    const workerUrl = join(dirname(fileURLToPath(import.meta.url)), "seed-worker.js");
    // The worker script is a sibling emitted alongside this module. If it is
    // absent (source-only / test runs, or a bundle that does not emit it),
    // throw so the caller degrades to in-process verification rather than
    // spawning workers that would error out.
    if (!existsSync(workerUrl)) {
      throw new Error(`seed-recover: worker script not found at ${workerUrl}`);
    }
    this.workers = [];
    for (let i = 0; i < count; i++) {
      this.workers.push(new Worker(workerUrl, { workerData: { params } }));
    }
  }

  private dispatchOne(worker: Worker, candidates: string[]): Promise<SeedBatchResult | null> {
    return new Promise<SeedBatchResult | null>((resolve) => {
      const cleanup = (): void => {
        worker.removeListener("message", onMessage);
        worker.removeListener("error", onError);
      };
      const onMessage = (data: unknown): void => {
        cleanup();
        resolve(data as SeedBatchResult);
      };
      const onError = (): void => {
        // A crashed worker must not hang the run and must not silently drop
        // the batch: resolve null so the engine degrades to in-process.
        cleanup();
        resolve(null);
      };
      worker.on("message", onMessage);
      worker.on("error", onError);
      worker.postMessage({ candidates });
    });
  }

  /** Verify one batch by partitioning it across the pool; null on worker error. */
  async dispatch(batch: string[]): Promise<SeedBatchResult | null> {
    const slices = chunk(batch, this.workers.length);
    const results = await Promise.all(
      this.workers.map((worker, index) => this.dispatchOne(worker, slices[index] ?? []))
    );
    let found = false;
    let mnemonic: string | null = null;
    for (const result of results) {
      if (result === null) return null;
      if (result.found) {
        found = true;
        mnemonic = result.mnemonic;
      }
    }
    return { found, mnemonic };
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
 * Recover a BIP-39 mnemonic with unknown words by enumerating wordlist
 * combinations, checksum-filtering, deriving addresses and comparing against
 * the known address. Returns on the FIRST match — a result is only ever
 * `found: true` when a derived address actually matched.
 *
 * Cooperative cancellation: when `options.shouldCancel` is provided and
 * returns true, the main loop stops at the next batch boundary and the
 * result carries `cancelled: true` (never `found: true` from that break).
 */
export async function recoverSeed(options: SeedRecoverOptions): Promise<SeedRecoverResult> {
  const startMs = Date.now();

  // 1. Fail-fast validation: coin, oracle address, phrase shape.
  const coin = validateCoin(options.coin);
  const passphrase = options.passphrase ?? "";
  if (options.knownAddress.trim().length === 0) {
    throw new Error("seed-recover: knownAddress is empty");
  }

  const phrase = options.phrase.map((w) => w.trim());
  const n = phrase.length;
  if (!VALID_WORD_COUNTS.includes(n)) {
    throw new Error(
      `seed-recover: mnemonic must be 12, 15, 18, 21 or 24 words (got ${n})`
    );
  }
  if (phrase.some((w) => w.length === 0)) {
    throw new Error("seed-recover: empty word in phrase");
  }

  // 2. Resolve unknown positions: explicit --positions (1-indexed) win;
  //    otherwise infer from "?" markers in the phrase.
  let unknowns: number[];
  if (options.positions !== undefined && options.positions.length > 0) {
    unknowns = options.positions.map((p) => p - 1);
    const seen = new Set<number>();
    for (const u of unknowns) {
      if (!Number.isInteger(u) || u < 0 || u >= n) {
        throw new Error(`seed-recover: position out of range (1..${n}): ${u + 1}`);
      }
      if (seen.has(u)) {
        throw new Error(`seed-recover: duplicate position ${u + 1}`);
      }
      seen.add(u);
      if (phrase[u] !== UNKNOWN_TOKEN) {
        throw new Error(
          `seed-recover: position ${u + 1} is not marked "${UNKNOWN_TOKEN}" — fix the phrase or --positions`
        );
      }
    }
  } else {
    unknowns = [];
    for (let i = 0; i < n; i++) {
      if (phrase[i] === UNKNOWN_TOKEN) unknowns.push(i);
    }
  }

  if (unknowns.length === 0) {
    throw new Error(
      `seed-recover: no unknown positions — nothing to recover (mark words with "${UNKNOWN_TOKEN}" or pass --positions)`
    );
  }
  if (unknowns.length > MAX_UNKNOWN_POSITIONS) {
    throw new Error(
      `too many unknowns — search space exceeds feasible bounds ` +
        `(${unknowns.length} unknown positions; max ${MAX_UNKNOWN_POSITIONS})`
    );
  }

  // 3. Known words must exist in the wordlist — a typo would make every
  //    candidate fail the checksum and silently produce a false "not found".
  const wordlist = englishWordlist();
  const knownWords = new Set(wordlist);
  const bad: string[] = [];
  for (let i = 0; i < n; i++) {
    const w = phrase[i];
    if (w !== undefined && w !== UNKNOWN_TOKEN && !knownWords.has(w)) {
      bad.push(`position ${i + 1}: "${w}"`);
    }
  }
  if (bad.length > 0) {
    throw new Error(
      `seed-recover: word(s) not in the BIP-39 English wordlist — ${bad.join(", ")}`
    );
  }

  // 4. Generator (checksum-filtered) + guarded worker pool.
  const stats: SeedRecoverStats = { examined: 0, valid: 0 };
  const gen = generateSeedCandidates(phrase, unknowns, wordlist, stats);

  const batchParams: SeedBatchParams = {
    knownAddress: options.knownAddress,
    coin,
    passphrase,
  };
  let pool: SeedWorkerPool | null = null;
  const workers = cpus().length || 1;
  if (workers > 1) {
    try {
      pool = new SeedWorkerPool(workers, batchParams);
    } catch {
      // Any failure to build the pool degrades to in-process verification.
      pool = null;
    }
  }

  let verified = 0;
  let found = false;
  let cancelled = false;
  let mnemonic: string | null = null;

  try {
    // 5. Main loop: pull checksum-valid candidates in batches, derive + compare.
    for (;;) {
      if (options.shouldCancel?.() === true) {
        cancelled = true;
        break;
      }

      const batch: string[] = [];
      for (let i = 0; i < DEFAULT_BATCH_SIZE; i++) {
        const next = await gen.next();
        if (next.done) break;
        batch.push(next.value);
      }
      if (batch.length === 0) break; // generator exhausted

      options.onProgress?.({
        examined: stats.examined,
        valid: stats.valid,
        verified,
        elapsedMs: Date.now() - startMs,
      });

      let result: SeedBatchResult;
      if (pool !== null) {
        // null => a worker errored: degrade THIS batch to in-process (never
        // treat a crash as "no match").
        result = (await pool.dispatch(batch)) ?? verifySeedBatch(batch, batchParams);
      } else {
        result = verifySeedBatch(batch, batchParams);
      }

      verified += batch.length;
      if (result.found && result.mnemonic !== null) {
        found = true;
        mnemonic = result.mnemonic;
        break;
      }
    }
  } finally {
    pool?.terminateAll();
  }

  return {
    found,
    cancelled,
    mnemonic,
    // "tested X / Y candidates" — X is every combination checksum-tested.
    candidatesTested: stats.examined,
    elapsedMs: Date.now() - startMs,
  };
}
