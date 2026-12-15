/// <reference path="../../../../src/cli/inquirer-shim.d.ts" />
import { z } from "zod";
import type { Writable } from "node:stream";
import { detectWallet, getPlugin } from "../../../../src/identify/index.js";
import { runCrack } from "../../../../src/cli/commands/crack.js";
import { createQuietContext } from "../cli-context.js";
import { resolveWithinRoots } from "../fs/paths.js";
import type { JobContext, JobOutcome, JobRunner } from "../types.js";

const paramsSchema = z.object({
  walletFile: z.string().min(1),
  profileFile: z.string().min(1),
  /** GPU (hashcat) fast-path; omitted/true = enabled (CLI parity), false = CPU-only. */
  gpu: z.boolean().optional(),
  workers: z.number().int().positive().optional(),
});

export const crackRunner: JobRunner = {
  capability: "crack",
  async run(ctx: JobContext): Promise<JobOutcome> {
    const parsed = paramsSchema.safeParse(ctx.params);
    if (!parsed.success) {
      return { status: "failed", summary: { found: false }, error: `invalid params: ${parsed.error.message}` };
    }
    const p = parsed.data;

    // Allowed-roots resolution (mirrors the sync routes) BEFORE any filesystem
    // access. Empty allowedRoots (JobService default in tests) = no restriction.
    let walletFile = p.walletFile;
    let profileFile = p.profileFile;
    if (ctx.allowedRoots.length > 0) {
      const w = resolveWithinRoots(ctx.allowedRoots, walletFile);
      if (!w.ok) {
        return {
          status: "failed",
          summary: { found: false },
          error: `crack: path not under allowed roots (${w.reason}): "${walletFile}"`,
        };
      }
      walletFile = w.path;
      const pr = resolveWithinRoots(ctx.allowedRoots, profileFile);
      if (!pr.ok) {
        return {
          status: "failed",
          summary: { found: false },
          error: `crack: path not under allowed roots (${pr.reason}): "${profileFile}"`,
        };
      }
      profileFile = pr.path;
    }

    // Pre-flight detection — runCrack also detects internally; this pre-flight
    // exists for a clean UI error on unrecognized wallets before any run starts,
    // and for the summary's walletType/detected metadata.
    const detection = detectWallet({ kind: "path", path: walletFile });
    if (detection.type === "unknown" || detection.confidence <= 0.5) {
      return {
        status: "failed",
        summary: { found: false },
        error: `crack: unrecognized wallet file "${p.walletFile}"`,
      };
    }
    try {
      getPlugin(detection.type);
    } catch {
      return {
        status: "failed",
        summary: { found: false },
        error: `crack: no plugin registered for "${detection.type}"`,
      };
    }

    const { ctx: quiet } = createQuietContext(ctx.sessionDir);
    try {
      const outcome = await runCrack({
        walletFile,
        profileFile,
        // undefined => runCrack enables GPU (CLI parity); false => CPU-only.
        gpu: p.gpu,
        workers: p.workers,
        shouldCancel: ctx.shouldCancel,
        // Live counter seam (M4): {candidatesTested} per verified batch.
        onProgress: (prog) => ctx.emitProgress(prog),
        ctx: quiet,
      });
      const meta = {
        candidatesTested: outcome.candidatesTested,
        elapsedMs: outcome.elapsedMs,
        throughput: outcome.throughput,
        passwordRecovered: outcome.passwordRecovered,
        mnemonicRecovered: outcome.mnemonicRecovered,
        walletType: detection.type,
        detected: detection.confidence,
      };
      if (!outcome.ok) {
        return { status: "failed", summary: { found: false, ...meta }, error: outcome.error ?? "crack failed" };
      }
      if (outcome.cancelled) {
        return { status: "cancelled", summary: { found: false, ...meta, note: "cancelled" } };
      }
      if (outcome.found && outcome.password !== null && outcome.password !== undefined) {
        return {
          status: "found",
          summary: { found: true, ...meta },
          // The vault is the only disk surface that ever holds the password.
          secret: { name: "password", value: outcome.password },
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
