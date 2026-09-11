// `recover wipe <session-dir> [--dry-run] [--passes N]`
//
// Securely wipe a session directory at the end of an engagement (guide §8.1).
// Every file in the session dir is overwritten with random data (3 passes by
// default) BEFORE it is unlinked, then the empty directory tree is removed — a
// shred-equivalent that destroys the data rather than merely unlinking it, so
// no recovered inode / stale block / swap page can resurrect a secret.
//
// A path-traversal guard refuses any target that resolves outside the session
// root, so a `../../etc`-style argument cannot reach outside the session.
//
// `--dry-run` reports what WOULD be wiped without overwriting or deleting.
//
// OFFLINE ONLY: no network calls (guide §8.3).

import { Command } from "commander";
import { green, red, gray, yellow } from "../colors.js";

import { wipeSessionDir, type WipeManifest } from "../../utils/secure-wipe.js";
import { buildContextFromCommand } from "../context.js";

import type { CliContext } from "../context.js";

export interface WipeInput {
  sessionDir: string;
  dryRun: boolean;
  passes?: number;
  ctx: CliContext;
}

export interface WipeResult {
  ok: boolean;
  dryRun: boolean;
  manifest: WipeManifest;
  reportLines: string[];
  error?: string;
}

/** A best-effort empty manifest for the guard/exception path. */
function emptyManifest(sessionDir: string, dryRun: boolean, passes: number, error: string): WipeManifest {
  return {
    dir: sessionDir,
    sessionRoot: sessionDir,
    dryRun,
    passes,
    files: [],
    totalBytes: 0,
    wipedAt: new Date().toISOString(),
    error,
  };
}

/** Run the wipe command. */
export async function runWipe(input: WipeInput): Promise<WipeResult> {
  const { sessionDir, dryRun, ctx } = input;
  const { logger } = ctx;
  const lines: string[] = [];
  const passes = typeof input.passes === "number" && input.passes > 0 ? Math.floor(input.passes) : 3;

  const emit = (line: string): void => {
    lines.push(line);
    logger.report(line);
  };

  emit(
    gray(
      `[wipe] ${dryRun ? "DRY RUN — " : ""}wiping "${sessionDir}" ` +
        `(${dryRun ? "report only; no deletion" : "overwrite-before-unlink, ${passes} passes"})`
    )
  );

  let manifest: WipeManifest;
  try {
    manifest = await wipeSessionDir(sessionDir, { sessionRoot: sessionDir, dryRun, passes });
  } catch (err) {
    // The traversal guard (and any unexpected error) surfaces here.
    const message = `wipe: ${(err as Error).message}`;
    logger.error(message);
    emit(red(message));
    const m = emptyManifest(sessionDir, dryRun, passes, message);
    return { ok: false, dryRun, manifest: m, reportLines: lines, error: message };
  }

  // Per-file lines (non-sensitive: path + size only — never secret contents).
  for (const f of manifest.files) {
    if (dryRun) {
      emit(yellow(`  would wipe ${f.relativePath} (${f.size} bytes, ${manifest.passes} passes)`));
    } else if (f.status === "error") {
      emit(red(`  ! ${f.relativePath}  (${f.error ?? "wipe failed"})`));
    } else {
      emit(
        green(
          `  ✓ ${f.relativePath}  (${f.size} bytes, ${f.passes} passes, ` +
            `${f.bytesOverwritten} bytes overwritten)`
        )
      );
    }
  }

  if (manifest.error) {
    emit(red(`  error: ${manifest.error}`));
  }

  const ok = manifest.error === undefined && manifest.files.every((f) => f.status !== "error");
  if (dryRun) {
    emit(
      yellow(
        `  dry run — ${manifest.files.length} file(s) would be wiped; ` +
          `nothing was overwritten or deleted`
      )
    );
  } else {
    emit(
      ok
        ? green(
            `  wiped ${manifest.files.length} file(s); ${manifest.totalBytes} bytes ` +
              `destroyed; session directory removed`
          )
        : red(`  wipe completed with errors`)
    );
  }

  return { ok, dryRun, manifest, reportLines: lines };
}

/** Register `recover wipe <session-dir> [--dry-run] [--passes N]`. */
export function registerWipe(program: Command): void {
  program
    .command("wipe")
    .description("Securely wipe a session directory (overwrite-before-unlink, shred-equivalent)")
    .argument("<session-dir>", "path to the session directory to wipe")
    .option("--dry-run", "report what would be wiped without deleting")
    .option("--passes <n>", "overwrite passes before unlinking (default 3)", (v: string) => parseInt(v, 10))
    .action((sessionDir: string, opts: { dryRun?: boolean; passes?: number }, command: Command) => {
      const ctx = buildContextFromCommand(command);
      void runWipe({
        sessionDir,
        dryRun: opts.dryRun === true,
        passes: typeof opts.passes === "number" ? opts.passes : undefined,
        ctx,
      }).catch((err: Error) => {
        ctx.logger.error(`wipe: ${err.message}`);
        process.exitCode = 1;
      });
    });
}
