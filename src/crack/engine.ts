// The cracking engine.
//
// OFFLINE ONLY: this module performs NO network calls anywhere.
//
// `crack()` is the primary, correctness-guaranteed entry point. It:
//   1. Parses the wallet file into `WalletParams` via the plugin.
//   2. Loads the `PasswordProfile` and initializes `generateCandidates()`.
//   3. Pulls candidates from the lazy generator in batches and verifies each
//      with `plugin.verify()`. When hashcat is available and the plugin
//      supplies a `hashcatLine()`, a GPU fast-path runs over the full
//      materialized candidate list FIRST. The GPU path is purely additive:
//      on a GPU miss the CPU path verifies those same candidates.
//   4. Stops at the FIRST verified match and returns `CrackResult{found:true}`.
//
// A candidate is ONLY ever reported found when `plugin.verify()` returns
// `{ found: true }`, so the engine can never emit a false positive.
//
// Correctness-first design (guide): the default path verifies in-process
// (single-threaded) and is what the tests exercise (workers=1). A genuine
// `worker_threads` path is provided for workers>1 but is guarded so that
// anything wrong with the worker pool degrades to in-process verification
// rather than producing an incorrect result. Parallelism is never allowed to
// sacrifice correctness.

import { existsSync, readFileSync } from "node:fs";
import { cpus } from "node:os";
import { Worker } from "node:worker_threads";
import { fileURLToPath } from "node:url";
import { dirname, join } from "node:path";

import type { CandidateGenerator, CrackOptions, CrackResult } from "../types/candidate.js";
import type { PasswordProfile } from "../types/profile.js";
import type { WalletInput, WalletParams, WalletPlugin } from "../types/wallet.js";

import { generateCandidates } from "../candidates/generator.js";
import { estimateSearchSpace } from "../candidates/estimator.js";

import { ProgressRenderer } from "./progress.js";
import { verifyBatch, type BatchResult } from "./worker.js";
import {
  readCheckpoint,
  writeCheckpoint,
  defaultCheckpointPath,
  type Checkpoint,
} from "./checkpoint.js";
import { isHashcatAvailable, runHashcat } from "./hashcat-bridge.js";
import { yieldToEventLoop } from "../utils/yield-loop.js";

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

/** Build the WalletInput for a wallet file path. */
function walletInputFor(path: string): WalletInput {
  return { kind: "path", path };
}

/** Load a PasswordProfile from a JSON file on disk. */
function loadProfile(path: string): PasswordProfile {
  const text = readFileSync(path, "utf8");
  return JSON.parse(text) as PasswordProfile;
}

/** Pull up to `size` candidates from the generator (or fewer if exhausted). */
async function pullBatch(gen: CandidateGenerator, size: number): Promise<string[]> {
  const batch: string[] = [];
  for (let i = 0; i < size; i++) {
    const next = await gen.next();
    if (next.done) break;
    batch.push(next.value);
  }
  return batch;
}

/** Advance the generator, discarding (not re-verifying) the first `n`. */
async function skip(gen: CandidateGenerator, n: number): Promise<void> {
  for (let i = 0; i < n; i++) {
    const next = await gen.next();
    if (next.done) return;
  }
}

/** Split `arr` into exactly `parts` contiguous slices (some may be empty). */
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

// ---------------------------------------------------------------------------
// Worker pool (guarded). Only used when workers > 1.
// ---------------------------------------------------------------------------

/**
 * A pool of `worker_threads` verifiers. The main process owns the candidate
 * generator and partitions each batch across the workers; each worker runs
 * the shared `verifyBatch` core and reports the first match. A dead worker
 * resolves as `{ found: false }` so it can never hang the run.
 */
class WorkerPool {
  private readonly workers: Worker[];

  constructor(count: number, params: WalletParams) {
    const workerUrl = join(
      dirname(fileURLToPath(import.meta.url)),
      "worker.js"
    );
    // The worker script is a sibling emitted alongside this module at build time.
    // If it is absent (e.g. source-only / test runs), throw so the caller degrades
    // to in-process verification rather than spawning workers that error out and
    // would silently resolve every batch as { found: false } (a false negative).
    if (!existsSync(workerUrl)) {
      throw new Error(`crack: worker script not found at ${workerUrl}`);
    }
    this.workers = [];
    for (let i = 0; i < count; i++) {
      const worker = new Worker(workerUrl, { workerData: { params } });
      this.workers.push(worker);
    }
  }

  private dispatchOne(worker: Worker, candidates: string[]): Promise<BatchResult> {
    return new Promise<BatchResult>((resolve) => {
      const cleanup = (): void => {
        worker.removeListener("message", onMessage);
        worker.removeListener("error", onError);
      };
      const onMessage = (data: unknown): void => {
        cleanup();
        resolve(data as BatchResult);
      };
      const onError = (): void => {
        // A crashed worker must not hang the run; treat it as no-match.
        cleanup();
        resolve({ found: false, password: null });
      };
      worker.on("message", onMessage);
      worker.on("error", onError);
      worker.postMessage({ candidates });
    });
  }

  /** Verify one batch by partitioning it across the pool in parallel. */
  async dispatch(batch: string[]): Promise<BatchResult> {
    const slices = chunk(batch, this.workers.length);
    const results = await Promise.all(
      this.workers.map((worker, index) =>
        this.dispatchOne(worker, slices[index] ?? [])
      )
    );
    let found = false;
    let password: string | null = null;
    for (const result of results) {
      if (result.found) {
        found = true;
        password = result.password;
      }
    }
    return { found, password };
  }

  /** Terminate every worker (called on found / completion / error). */
  terminateAll(): void {
    for (const worker of this.workers) {
      worker.removeAllListeners();
      void worker.terminate();
    }
  }
}

// ---------------------------------------------------------------------------
// Engine
// ---------------------------------------------------------------------------

const DEFAULT_BATCH_SIZE = 1000;
const DEFAULT_CHECKPOINT_INTERVAL = 1000;
const FALLBACK_MAX_CANDIDATES = 1_000_000_000;

export interface NormalizedCrackOptions {
  walletFile: string;
  profileFile: string;
  workers: number;
  batchSize: number;
  maxCandidates: number;
  checkpointInterval: number;
  resumeFrom: string | null;
  gpu: boolean;
}

/** Normalize a raw CrackOptions, applying sane production defaults. */
export function normalizeOptions(
  options: CrackOptions,
  estimatedTotal: number
): NormalizedCrackOptions {
  const coreCpus = cpus().length || 1;
  return {
    walletFile: options.walletFile,
    profileFile: options.profileFile,
    workers: options.workers > 0 ? options.workers : coreCpus,
    batchSize: options.batchSize > 0 ? options.batchSize : DEFAULT_BATCH_SIZE,
    maxCandidates:
      options.maxCandidates > 0
        ? options.maxCandidates
        : estimatedTotal > 0
          ? estimatedTotal
          : FALLBACK_MAX_CANDIDATES,
    checkpointInterval:
      options.checkpointInterval > 0
        ? options.checkpointInterval
        : DEFAULT_CHECKPOINT_INTERVAL,
    resumeFrom: options.resumeFrom ?? null,
    gpu: options.gpu !== false,
  };
}

/**
 * Run a single cracking attempt against a wallet, verifying candidate
 * passwords from the profile until one matches (or the range is exhausted).
 *
 * Cooperative cancellation: when `options.shouldCancel` is provided and
 * returns true, the run stops at the next batch boundary and the result
 * carries `cancelled: true` (never `found: true` from that break).
 *
 * @param options cracking options (wallet file, profile file, worker count, ...)
 * @param plugin  the wallet plugin — the sole verification oracle
 * @returns       CrackResult; `found` is true only on a verified match
 */
export async function crack(
  options: CrackOptions,
  plugin: WalletPlugin
): Promise<CrackResult> {
  // 1. Parse the wallet file into verification parameters.
  const params = plugin.parse(walletInputFor(options.walletFile));

  // 2. Load the profile + estimate the search space (for progress / defaults).
  const profile = loadProfile(options.profileFile);
  const estimatedTotal = estimateSearchSpace(profile);

  const cfg = normalizeOptions(options, estimatedTotal);
  const checkpointPath =
    cfg.resumeFrom ?? defaultCheckpointPath(cfg.walletFile);

  // 3. Resume offset: skip already-verified candidates.
  //
  // A resume is only SOUND if the candidate sequence is identical to the one
  // that produced the checkpoint. That sequence is determined by the profile and
  // the wallet file, so the checkpoint carries integrity guards for both. If
  // either differs from this run, the offset points at the wrong place in the
  // generator and must NOT be trusted — otherwise we could skip over (or land
  // past) the real password. We fall back to a fresh run (offset 0).
  let alreadyTested = 0;
  if (cfg.resumeFrom !== null) {
    const cp = readCheckpoint(cfg.resumeFrom);
    if (
      cp !== null &&
      cp.profileFile === cfg.profileFile &&
      cp.walletFile === cfg.walletFile
    ) {
      alreadyTested = cp.candidatesTested;
    }
    // else: profile/wallet mismatch (or corrupt checkpoint) — start fresh.
  }

  // 4. Generator + resume-skip.
  const gen = generateCandidates(profile);
  await skip(gen, alreadyTested);

  // 4b. GPU fast-path (hashcat). PURELY ADDITIVE: a hashcat miss (or any
  // hashcat error / parse failure) never proves the password is absent from
  // the list — e.g. Keplr's mode 10900 line can never match (the stored MAC
  // is SHA256(derived-half||cipher-half), not raw PBKDF2 output) and
  // MetaMask v3 lines are rejected by 15600. So on a miss the engine falls
  // through and the CPU path below verifies the SAME materialized list.
  // On a GPU HIT the plugin's verify() always re-confirms before reporting —
  // hashcat alone is never trusted.
  const startMs = Date.now();
  let gpuCandidates: string[] | null = null;
  if (cfg.gpu && plugin.hashcatLine && isHashcatAvailable()) {
    // The whole GPU attempt is exception-proof: the GPU is purely additive,
    // so any throw (e.g. from plugin.hashcatLine) must fall through to the
    // CPU path, never reject crack().
    try {
      const hc = plugin.hashcatLine(params);
      if (hc) {
        // Materialize the remaining candidates (targeted recovery = bounded list).
        const allCandidates: string[] = [];
        const gpuMax = cfg.maxCandidates - alreadyTested;
        for (let i = 0; i < gpuMax; i++) {
          const next = await gen.next();
          if (next.done) break;
          allCandidates.push(next.value);
        }

        // Hand the materialized list to the CPU path BEFORE the GPU run: if
        // anything below throws, the CPU loop still verifies this same list
        // instead of re-pulling an exhausted generator.
        gpuCandidates = allCandidates;

        if (allCandidates.length > 0) {
          const gpuResult = await runHashcat(
            hc.mode,
            hc.line,
            allCandidates,
            600_000 // 10 minute timeout for the full GPU run
          );

          if (gpuResult !== null && plugin.verify(gpuResult, params).found) {
            // hashcat found it AND the plugin confirmed — report immediately.
            const testedNow = alreadyTested + allCandidates.length;
            const elapsedMs = Date.now() - startMs;
            writeCheckpoint(checkpointPath, {
              candidatesTested: testedNow,
              profileFile: cfg.profileFile,
              walletFile: cfg.walletFile,
              updatedAt: new Date().toISOString(),
              done: true,
            });
            return {
              found: true,
              password: gpuResult,
              candidatesTested: testedNow,
              elapsedMs,
              throughput:
                elapsedMs > 0 ? testedNow / (elapsedMs / 1000) : testedNow,
            };
          }
        }
        // GPU miss: fall through — the CPU loop below consumes gpuCandidates
        // rather than the (exhausted) generator.
      }
    } catch {
      // GPU exception: gpuCandidates holds whatever was materialized before
      // the throw (or null) and the CPU path continues unchanged.
    }
  }

  // 5. Progress renderer + worker pool (guarded).
  const renderer = new ProgressRenderer({ estimatedTotal });
  let pool: WorkerPool | null = null;
  if (cfg.workers > 1) {
    try {
      pool = new WorkerPool(cfg.workers, params);
    } catch {
      // Any failure to build the pool degrades to in-process verification.
      pool = null;
    }
  }

  let tested = alreadyTested;
  let found = false;
  let password: string | null = null;
  let newSinceCheckpoint = 0;
  let cancelled = false;

  try {
    // 6. Main loop: pull a batch, verify, stop on first match.
    while (tested < cfg.maxCandidates) {
      // Cooperative cancellation: checked at each batch boundary (never mid-
      // batch), so a cancelled run stops cleanly at a batch edge.
      if (options.shouldCancel?.() === true) {
        cancelled = true;
        break;
      }

      const remaining = cfg.maxCandidates - tested;
      const effSize = Math.min(cfg.batchSize, remaining);
      if (effSize <= 0) break;

      // After the GPU fast-path the generator is exhausted; the CPU loop then
      // consumes the already-materialized GPU candidate list (fall-through).
      const batch =
        gpuCandidates !== null
          ? gpuCandidates.splice(0, effSize)
          : await pullBatch(gen, effSize);
      if (batch.length === 0) break; // generator / GPU list exhausted

      const result: BatchResult =
        pool !== null ? await pool.dispatch(batch) : verifyBatch(plugin, params, batch);

      // Count the whole batch as verified. `batch.length <= effSize <= remaining`
      // guarantees `tested` never exceeds `maxCandidates`.
      tested += batch.length;
      newSinceCheckpoint += batch.length;

      if (result.found) {
        found = true;
        password = result.password;
        break;
      }

      options.onProgress?.({ candidatesTested: tested });

      renderer.update({
        candidatesTested: tested,
        nowMs: Date.now(),
        password,
      });

      if (newSinceCheckpoint >= cfg.checkpointInterval) {
        newSinceCheckpoint = 0;
        writeCheckpoint(checkpointPath, {
          candidatesTested: tested,
          profileFile: cfg.profileFile,
          walletFile: cfg.walletFile,
          updatedAt: new Date().toISOString(),
          done: false,
        });
      }

      // Yield to the event loop between batches so an embedder (the UI server's
      // SSE broadcaster) can flush progress writes while the run is in flight.
      // Without this the in-process verifyBatch loop (workers=1, or the dist
      // bundle where the worker.js sibling is absent) saturates the loop and
      // live counters only arrive after the run ends. One setImmediate per
      // batch (~1000 candidates) is negligible against the batch verify cost.
      await yieldToEventLoop();
    }

    // 7. Final state: write a terminal checkpoint, render the summary.
    const terminalCheckpoint: Checkpoint = {
      candidatesTested: tested,
      profileFile: cfg.profileFile,
      walletFile: cfg.walletFile,
      updatedAt: new Date().toISOString(),
      done: true,
    };
    writeCheckpoint(checkpointPath, terminalCheckpoint);

    const elapsedMs = Date.now() - startMs;
    renderer.finish({ candidatesTested: tested, nowMs: Date.now(), password }, { found });

    const throughput =
      elapsedMs > 0 ? tested / (elapsedMs / 1000) : tested;

    return {
      found,
      password,
      candidatesTested: tested,
      elapsedMs,
      throughput,
      cancelled,
    };
  } finally {
    // 8. Always tear the worker pool down (found, exhausted, or error).
    pool?.terminateAll();
  }
}

/**
 * Object-oriented wrapper around {@link crack} for callers that prefer a
 * class. Holds the plugin and runs one attempt via `run()`.
 */
export class CrackEngine {
  constructor(private readonly plugin: WalletPlugin) {}

  async run(options: CrackOptions): Promise<CrackResult> {
    return crack(options, this.plugin);
  }
}
