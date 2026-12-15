/// <reference path="../../../../src/cli/inquirer-shim.d.ts" />
import { z } from "zod";
import type { Writable } from "node:stream";
import { join } from "node:path";
import { runArtifacts } from "../../../../src/cli/commands/artifacts.js";
import { createQuietContext } from "../cli-context.js";
import { resolveWithinRoots } from "../fs/paths.js";
import type { JobContext, JobOutcome, JobRunner } from "../types.js";

// No counter seam — scanners expose no progress hooks (M4 plan deferral).

const paramsSchema = z.object({
  /** Files or directories to scan; each resolved within the allowed roots. */
  paths: z.array(z.string().min(1)).min(1),
  /** Artifact type filter; omitted = "all" (CLI parity). */
  type: z.enum(["browser", "clipboard", "shell", "exports", "notes", "all"]).optional(),
  /** Secret-file destination; default <sessionDir>/ui/artifacts-output. */
  outputDir: z.string().min(1).optional(),
});

/**
 * Artifacts job adapter. Found-as-success convention: runArtifacts' ok=true
 * maps to job status "found" even at hitCount 0 — the scan RAN; the counts
 * ride the summary, and the UI browses the outputDir files via the M1 fs API
 * (a file-read endpoint arrives in Task 6). Engine-level failures share the
 * ok:false channel, so !ok maps to a failed outcome with the engine's message.
 *
 * Secrets-on-disk convention: with outputDir set (the UI defaults it under
 * <sessionDir>/ui/, gitignored), the scanner writes recovered phrases/keys as
 * bare-secret FILES there under the CLI's ⚠ "secure or wipe after use"
 * warning; the registry record stays secret-free because the params are only
 * paths + type and the summary carries counts + outputDir. outputDir is
 * created by the scanner (mkdir recursive) — the adapter never creates it.
 *
 * Allowed roots: user-supplied paths and outputDir are resolved via
 * resolveWithinRoots BEFORE any filesystem access; a non-resolvable path is a
 * clean failed outcome naming the path. The DEFAULT allowedRoots are
 * [homedir, tmpdir] — external-drive paths (/mnt, /media) need a
 * UI_ALLOWED_ROOTS extension to be scannable.
 */
export const artifactsRunner: JobRunner = {
  capability: "artifacts",
  async run(ctx: JobContext): Promise<JobOutcome> {
    const parsed = paramsSchema.safeParse(ctx.params);
    if (!parsed.success) {
      return { status: "failed", summary: { found: false }, error: `invalid params: ${parsed.error.message}` };
    }
    const p = parsed.data;

    // Server-generated default destination; user-supplied outputDir resolves
    // within the allowed roots. Empty allowedRoots = no restriction.
    let outputDir = p.outputDir ?? join(ctx.sessionDir, "ui", "artifacts-output");
    let paths = p.paths;
    if (ctx.allowedRoots.length > 0) {
      const resolved: string[] = [];
      for (const path of p.paths) {
        const pr = resolveWithinRoots(ctx.allowedRoots, path);
        if (!pr.ok) {
          return {
            status: "failed",
            summary: { found: false },
            error: `artifacts: path not under allowed roots (${pr.reason}): "${path}"`,
          };
        }
        resolved.push(pr.path);
      }
      paths = resolved;
      if (p.outputDir !== undefined) {
        const od = resolveWithinRoots(ctx.allowedRoots, p.outputDir);
        if (!od.ok) {
          return {
            status: "failed",
            summary: { found: false },
            error: `artifacts: outputDir not under allowed roots (${od.reason}): "${p.outputDir}"`,
          };
        }
        outputDir = od.path;
      }
    }

    const { ctx: quiet } = createQuietContext(ctx.sessionDir);
    try {
      // NO cancel seam: runArtifacts/scanArtifacts take no shouldCancel —
      // this job ships without cancel (no engine surgery).
      const result = await runArtifacts({
        paths,
        type: p.type ?? "all",
        outputDir,
        ctx: quiet,
      });
      const meta = {
        note: `${result.hitCount} hits in ${result.scannedFileCount} files`,
        hitCount: result.hitCount,
        scannedFileCount: result.scannedFileCount,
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
