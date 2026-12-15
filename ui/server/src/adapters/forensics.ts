/// <reference path="../../../../src/cli/inquirer-shim.d.ts" />
import { z } from "zod";
import type { Writable } from "node:stream";
import { join } from "node:path";
import { runForensics } from "../../../../src/cli/commands/forensics.js";
import { createQuietContext } from "../cli-context.js";
import { resolveWithinRoots } from "../fs/paths.js";
import type { JobContext, JobOutcome, JobRunner } from "../types.js";

// No counter seam — scanners expose no progress hooks (M4 plan deferral).

const paramsSchema = z.object({
  /**
   * Raw disk image / file to carve — GB-scale: a SERVER-SIDE path ONLY, never
   * an upload (the M1 upload endpoint caps at 50 MiB and is not the way).
   */
  image: z.string().min(1),
  /** Carved-fragment destination; default <sessionDir>/ui/forensics-output. */
  outputDir: z.string().min(1).optional(),
});

/**
 * Forensics job adapter. Found-as-success convention: runForensics' ok=true
 * maps to job status "found" even at candidateCount 0 — the carve RAN; the
 * count rides the summary, and the UI browses the outputDir files via the M1
 * fs API (a file-read endpoint arrives in Task 6). Engine-level failures
 * share the ok:false channel, so !ok maps to a failed outcome with the
 * engine's message.
 *
 * Secrets-on-disk convention: carveWalletsFromImage writes candidate fragments
 * — including bare-secret plaintext mnemonic/key files — into outputDir (the
 * CLI's ⚠ "secure or wipe after use" warning applies); the registry record
 * stays secret-free because the params are only paths and the summary carries
 * the count + outputDir. outputDir is created by the carver (mkdir recursive)
 * — the adapter never creates it.
 *
 * Allowed roots: the image path and a user-supplied outputDir resolve via
 * resolveWithinRoots BEFORE any filesystem access; a non-resolvable path is a
 * clean failed outcome naming the path. The DEFAULT allowedRoots are
 * [homedir, tmpdir] — external-drive images (/mnt, /media) need a
 * UI_ALLOWED_ROOTS extension to be carveable.
 *
 * candidateCount counts structural fragments only; a plaintext-only carve
 * writes secret .txt files with candidateCount 0 — the outputDir browse
 * (Task 6) is the operator's source of truth.
 */
export const forensicsRunner: JobRunner = {
  capability: "forensics",
  async run(ctx: JobContext): Promise<JobOutcome> {
    const parsed = paramsSchema.safeParse(ctx.params);
    if (!parsed.success) {
      return { status: "failed", summary: { found: false }, error: `invalid params: ${parsed.error.message}` };
    }
    const p = parsed.data;

    // Server-generated default destination; user-supplied paths resolve within
    // the allowed roots. Empty allowedRoots = no restriction.
    let image = p.image;
    let outputDir = p.outputDir ?? join(ctx.sessionDir, "ui", "forensics-output");
    if (ctx.allowedRoots.length > 0) {
      const ir = resolveWithinRoots(ctx.allowedRoots, image);
      if (!ir.ok) {
        return {
          status: "failed",
          summary: { found: false },
          error: `forensics: image not under allowed roots (${ir.reason}): "${p.image}"`,
        };
      }
      image = ir.path;
      if (p.outputDir !== undefined) {
        const od = resolveWithinRoots(ctx.allowedRoots, p.outputDir);
        if (!od.ok) {
          return {
            status: "failed",
            summary: { found: false },
            error: `forensics: outputDir not under allowed roots (${od.reason}): "${p.outputDir}"`,
          };
        }
        outputDir = od.path;
      }
    }

    const { ctx: quiet } = createQuietContext(ctx.sessionDir);
    try {
      // NO cancel seam: runForensics/carveWalletsFromImage take no
      // shouldCancel — this job ships without cancel (no engine surgery).
      const result = await runForensics({ image, outputDir, ctx: quiet });
      const meta = {
        note: `${result.candidateCount} candidates carved`,
        candidateCount: result.candidateCount,
        outputDir,
      };
      if (!result.ok) {
        return { status: "failed", summary: { found: false, ...meta }, error: result.message };
      }
      return { status: "found", summary: { found: true, ...meta } };
    } catch (err) {
      return { status: "failed", summary: { found: false }, error: err instanceof Error ? err.message : String(err) };
    } finally {
      (quiet.out as unknown as Writable).destroy();
    }
  },
};
