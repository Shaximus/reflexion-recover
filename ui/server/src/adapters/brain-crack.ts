/// <reference path="../../../../src/cli/inquirer-shim.d.ts" />
import { z } from "zod";
import type { Writable } from "node:stream";
import { runBrainCrack } from "../../../../src/cli/commands/brain-crack.js";
import { createQuietContext } from "../cli-context.js";
import { resolveWithinRoots } from "../fs/paths.js";
import type { JobContext, JobOutcome, JobRunner } from "../types.js";

const paramsSchema = z.object({
  /** Known address the passphrase must reproduce (the oracle). */
  address: z.string().min(1),
  coin: z.enum(["btc", "eth"]),
  profileFile: z.string().min(1),
  /** GPU (hashcat custom pipeline) fast-path; omitted/true = enabled (CLI parity), false = CPU-only. */
  gpu: z.boolean().optional(),
});

export const brainCrackRunner: JobRunner = {
  capability: "brain-crack",
  async run(ctx: JobContext): Promise<JobOutcome> {
    const parsed = paramsSchema.safeParse(ctx.params);
    if (!parsed.success) {
      return { status: "failed", summary: { found: false }, error: `invalid params: ${parsed.error.message}` };
    }
    const p = parsed.data;

    // Allowed-roots resolution BEFORE any filesystem access (profile load
    // happens inside runBrainCrack). Empty allowedRoots = no restriction.
    let profileFile = p.profileFile;
    if (ctx.allowedRoots.length > 0) {
      const pr = resolveWithinRoots(ctx.allowedRoots, profileFile);
      if (!pr.ok) {
        return {
          status: "failed",
          summary: { found: false },
          error: `brain-crack: path not under allowed roots (${pr.reason}): "${p.profileFile}"`,
        };
      }
      profileFile = pr.path;
    }

    const { ctx: quiet } = createQuietContext(ctx.sessionDir);
    try {
      // NO cancel seam: runBrainCrack/crackBrainWallet take no shouldCancel
      // — these jobs ship without cancel (no engine surgery).
      const outcome = await runBrainCrack({
        address: p.address,
        coin: p.coin,
        profile: profileFile,
        // undefined => GPU enabled (CLI parity); false => CPU-only.
        gpu: p.gpu,
        // Live counter seam (M4): {tested, elapsedMs} per verified batch.
        onProgress: (prog) => ctx.emitProgress(prog),
        ctx: quiet,
      });
      const meta = {
        candidatesTested: outcome.candidatesTested,
        elapsedMs: outcome.elapsedMs,
        throughput: outcome.throughput,
        passphraseRecovered: outcome.passphraseRecovered,
        invalidKeysSkipped: outcome.invalidKeysSkipped,
        coin: p.coin,
        address: p.address,
      };
      if (!outcome.ok) {
        return { status: "failed", summary: { found: false, ...meta }, error: outcome.error ?? "brain-crack failed" };
      }
      if (outcome.found && typeof outcome.passphrase === "string") {
        return {
          status: "found",
          summary: { found: true, ...meta },
          // The vault is the only disk-adjacent surface that ever holds the
          // passphrase; the summary carries the boolean flag only.
          secret: { name: "passphrase", value: outcome.passphrase },
        };
      }
      return { status: "not-found", summary: { found: false, ...meta, note: "no candidate verified" } };
    } catch (err) {
      return { status: "failed", summary: { found: false }, error: err instanceof Error ? err.message : String(err) };
    } finally {
      (quiet.out as unknown as Writable).destroy();
    }
  },
};
