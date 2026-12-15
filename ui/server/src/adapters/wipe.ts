/// <reference path="../../../../src/cli/inquirer-shim.d.ts" />
import { z } from "zod";
import type { Writable } from "node:stream";
import { resolve, parse } from "node:path";
import { runWipe, type WipeResult } from "../../../../src/cli/commands/wipe.js";
import { createQuietContext } from "../cli-context.js";
import { resolveWithinRoots } from "../fs/paths.js";
import type { JobContext, JobOutcome, JobRunner, UiConfig } from "../types.js";

/**
 * Dry-run preview for POST /api/sync/wipe-preview: the manifest shows what
 * WOULD be shredded; nothing is overwritten or deleted. Already-resolved,
 * absolute session dir.
 */
export async function previewWipe(cfg: UiConfig, sessionDir: string): Promise<WipeResult> {
  const { ctx } = createQuietContext(cfg.sessionDir);
  try {
    return await runWipe({ sessionDir, dryRun: true, ctx });
  } finally {
    (ctx.out as unknown as Writable).destroy();
  }
}

const paramsSchema = z.object({
  sessionDir: z.string().min(1).optional(),
  passes: z.number().int().positive().optional(),
});

/**
 * Wipe job runner (capability "wipe"): overwrite-before-unlink of a session
 * directory (runWipe, dryRun:false), defaulting to the configured session
 * dir. sessionDir is resolved inside JobContext.allowedRoots when those are
 * non-empty, and the resolved target must never be a filesystem root — a UI
 * typo of "/" is refused before any byte is touched.
 *
 * OUTCOME — found-as-success convention: runWipe has no "found" semantics,
 * but JobResultSummary.found is a boolean, so a completed wipe reports
 * status "found" with summary { found: true, note: "wiped <N> files
 * (<M> bytes)" }. Here found:true means "the operation succeeded"; the UI
 * shows the note, never the boolean. Errors report "failed".
 *
 * runWipe has NO cancel support (it is fast IO), so wipe jobs ship without
 * cancel: ctx.shouldCancel is deliberately not consulted.
 */
export const wipeRunner: JobRunner = {
  capability: "wipe",
  async run(ctx: JobContext): Promise<JobOutcome> {
    const parsed = paramsSchema.safeParse(ctx.params);
    if (!parsed.success) {
      return { status: "failed", summary: { found: false }, error: `invalid params: ${parsed.error.message}` };
    }
    const raw = parsed.data.sessionDir ?? ctx.sessionDir;

    // Allowed-roots resolution (mirrors the sync routes) BEFORE any filesystem
    // access. Empty allowedRoots (JobService default in tests) = no restriction.
    let sessionDir = raw;
    if (ctx.allowedRoots.length > 0) {
      const r = resolveWithinRoots(ctx.allowedRoots, raw);
      if (!r.ok) {
        return {
          status: "failed",
          summary: { found: false },
          error: `wipe: path not under allowed roots (${r.reason}): "${raw}"`,
        };
      }
      sessionDir = r.path;
    }

    // Root guard: never shred "/" (or any drive/filesystem root) on a typo.
    const target = resolve(sessionDir);
    if (target === parse(target).root) {
      return {
        status: "failed",
        summary: { found: false },
        error: `wipe: refusing to wipe filesystem root "${target}"`,
      };
    }

    const { ctx: quiet } = createQuietContext(ctx.sessionDir);
    try {
      const outcome = await runWipe({
        sessionDir: target,
        dryRun: false,
        passes: parsed.data.passes,
        ctx: quiet,
      });
      if (!outcome.ok) {
        return {
          status: "failed",
          summary: { found: false },
          error: outcome.error ?? outcome.manifest.error ?? "wipe failed",
        };
      }
      return {
        status: "found",
        summary: {
          found: true,
          note: `wiped ${outcome.manifest.files.length} files (${outcome.manifest.totalBytes} bytes)`,
        },
      };
    } catch (err) {
      return { status: "failed", summary: { found: false }, error: err instanceof Error ? err.message : String(err) };
    } finally {
      (quiet.out as unknown as Writable).destroy();
    }
  },
};
