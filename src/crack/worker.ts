// Worker-thread verifier for the cracker.
//
// OFFLINE ONLY: no network calls. This module does two things:
//   1. Exports `verifyBatch`, the pure verification core shared by the
//      single-threaded and worker-thread paths (so both are identical).
//   2. When loaded as a Node `worker_threads` Worker, wires `parentPort`
//      to verify incoming candidate batches and post the result back.
//
// A candidate is only ever reported "found" when `plugin.verify()` returns
// `{ found: true }` — the plugin is the sole source of truth, so the cracker
// can never emit a false positive.

import { workerData, parentPort } from "node:worker_threads";
import type { WalletPlugin, WalletParams } from "../types/wallet.js";
import { KeplrPlugin } from "../plugins/keplr/plugin.js";

export interface BatchResult {
  /** True iff at least one candidate in the batch verified as the password. */
  found: boolean;
  /** The matching candidate, or null when nothing matched. */
  password: string | null;
}

/**
 * Reconstruct a plugin instance from its wallet type. Only used inside a worker
 * (the plugin itself is not structurally-cloneable). `verify()` is a pure
 * function of (password, params), so a freshly-built plugin reproduces the
 * exact same result as the main process.
 */
export function buildPluginFromType(params: WalletParams): WalletPlugin {
  switch (params.walletType) {
    case "keplr":
      return new KeplrPlugin();
    default:
      throw new Error(
        `worker: no verifier registered for wallet type "${params.walletType}"`
      );
  }
}

/**
 * Verify a batch of candidate passwords against the plugin. Returns the first
 * match (if any). Deterministic and side-effect free. This is the single
 * correctness core shared by the in-process and worker-thread paths.
 */
export function verifyBatch(
  plugin: WalletPlugin,
  params: WalletParams,
  candidates: string[]
): BatchResult {
  for (const candidate of candidates) {
    const result = plugin.verify(candidate, params);
    if (result.found) {
      return { found: true, password: candidate };
    }
  }
  return { found: false, password: null };
}

// ---------------------------------------------------------------------------
// Worker-thread wiring (only active when this file is loaded as a Worker).
// ---------------------------------------------------------------------------

interface WorkerData {
  params: WalletParams;
}

const data = workerData as WorkerData | undefined;
if (parentPort !== null && data !== undefined) {
  const plugin = buildPluginFromType(data.params);
  const params = data.params;

  parentPort.on("message", (message: { candidates: string[] }) => {
    const result = verifyBatch(plugin, params, message.candidates);
    parentPort?.postMessage(result);
  });
}
