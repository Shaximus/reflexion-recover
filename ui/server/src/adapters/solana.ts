/// <reference path="../../../../src/cli/inquirer-shim.d.ts" />
import type { Writable } from "node:stream";
import { existsSync } from "node:fs";
import { runSolana, type SolanaCommandResult } from "../../../../src/cli/commands/solana.js";
import { createQuietContext } from "../cli-context.js";
import { resolveWithinRoots } from "../fs/paths.js";
import type { UiConfig } from "../types.js";

export interface SolanaSyncOutcome {
  /** The SolanaCommandResult MINUS the additive privateKey field (safe to return inline). */
  result: Omit<SolanaCommandResult, "privateKey">;
  /** `[{ name: "privateKey", value }]` when a keypair was emitted, else `[]`. */
  secrets: { name: "privateKey"; value: string }[];
}

/**
 * Run the solana command for the sync surface.
 *
 * Keypair input HEURISTIC (per the plan): if the value resolves to an EXISTING
 * file under cfg.allowedRoots it is treated as a PATH (the recommended form —
 * keypair.json / exported secret file, keeps the secret off argv); otherwise it
 * is treated as a LITERAL base58/base64 secret string. Documented consequence:
 * with roots configured, an existing keypair.json OUTSIDE the roots falls
 * through to literal parsing and fails with the CLI's "not a recognizable
 * keypair" error. Sync results are never persisted, so the private key is safe
 * to hand back inline (split off `result` into `secrets`); the vault remains
 * job-only. `out`, when given, must already be resolved within roots by the
 * route.
 */
export async function runSolanaSync(
  cfg: UiConfig,
  input: { keypair: string; out?: string }
): Promise<SolanaSyncOutcome> {
  let keypair = input.keypair;
  if (cfg.allowedRoots.length > 0) {
    const resolved = resolveWithinRoots(cfg.allowedRoots, input.keypair);
    // Path form only when it resolves under the roots AND exists; anything
    // else is passed through untouched for the CLI's literal-shape parsers.
    if (resolved.ok && existsSync(resolved.path)) keypair = resolved.path;
  }
  const { ctx } = createQuietContext(cfg.sessionDir);
  try {
    const result = await runSolana({ keypair, out: input.out, ctx });
    const { privateKey, ...rest } = result;
    return {
      result: rest,
      secrets: privateKey ? [{ name: "privateKey", value: privateKey }] : [],
    };
  } finally {
    (ctx.out as unknown as Writable).destroy();
  }
}
