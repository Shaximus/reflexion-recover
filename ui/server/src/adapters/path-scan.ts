/// <reference path="../../../../src/cli/inquirer-shim.d.ts" />
import type { Writable } from "node:stream";
import { runPathScan, type PathScanOutcome } from "../../../../src/cli/commands/path-scan.js";
import { createQuietContext } from "../cli-context.js";
import type { UiConfig } from "../types.js";

/**
 * Run the path-scan command for the sync surface.
 *
 * The mnemonic/passphrase inputs and every derived address are request-scoped
 * secrets-adjacent data: runPathScan never prints or persists them, the sync
 * route never registers a job record, and the response is Cache-Control:
 * no-store (uniform with the other secret-adjacent sync routes even though
 * the groups/addresses themselves are NOT secret). Input shaping (coin
 * default, depth clamp) is the route's wire-boundary job; this adapter only
 * forwards a validated input and destroys the quiet ctx.
 */
export async function runPathScanSync(
  cfg: UiConfig,
  input: { mnemonic: string; passphrase?: string; coin: string; depth: number }
): Promise<PathScanOutcome> {
  const { ctx } = createQuietContext(cfg.sessionDir);
  try {
    return await runPathScan({
      mnemonic: input.mnemonic,
      passphrase: input.passphrase,
      coin: input.coin,
      depth: input.depth,
      ctx,
    });
  } finally {
    (ctx.out as unknown as Writable).destroy();
  }
}
