// `recover artifacts <paths...> [--type <type>] [--output-dir <dir>]` — scan
// secret-bearing artifacts on the local machine for BIP-39 mnemonics and raw
// private keys.
//
// OFFLINE ONLY: pure local file I/O + deliverable E's scanners (the detection
// layer). No network access, no new crypto or wordlist logic.
//
// The paths are auto-detected (filename / directory structure / content shape —
// see src/artifacts/detect.ts for the documented heuristics) and dispatched to
// the five sub-scanners: browser profiles (Chromium LevelDB stores), clipboard
// history (clipman / CopyQ), shell history, password-manager exports
// (Bitwarden / KeePassXC / 1Password) and note databases (Apple / Samsung
// Notes). Unknown paths get a generic raw byte scan; filter mismatches and
// missing paths become skip messages, never crashes.
//
// SECURITY (guide §8.4): the terminal summary shows artifact type + location +
// counts only. Recovered phrases/keys go to --output-dir files (carver-style
// naming, "⚠ Output directory contains recovered secrets — secure or wipe after
// use" warning); WITHOUT --output-dir they print to the terminal via
// logger.reportSecret. Secrets never reach the log file.

import { Command } from "commander";
import { green, red, yellow, gray } from "../colors.js";

import { scanArtifacts, VALID_FILTERS } from "../../artifacts/index.js";
import type { ArtifactFilter, ArtifactScanReport } from "../../artifacts/index.js";
import { buildContextFromCommand } from "../context.js";
import type { CliContext } from "../context.js";

export interface ArtifactsInput {
  /** Paths to scan (files or directories); resolved by the orchestrator. */
  paths: string[];
  /** browser | clipboard | shell | exports | notes | all (default: all). */
  type: string;
  /** Write recovered secrets to files here; without it, terminal-only. */
  outputDir?: string;
  ctx: CliContext;
}

export interface ArtifactsResult {
  ok: boolean;
  implemented: boolean;
  message: string;
  reportLines: string[];
  hitCount: number;
  scannedFileCount: number;
  outputDir?: string;
}

/** Run the artifacts command: scan artifacts and report hits + secret files. */
export async function runArtifacts(input: ArtifactsInput): Promise<ArtifactsResult> {
  const { paths, type, outputDir, ctx } = input;
  const { logger } = ctx;
  const lines: string[] = [];

  const emit = (line: string): void => {
    lines.push(line);
    logger.report(line);
  };

  if (!VALID_FILTERS.includes(type)) {
    const message = `artifacts: invalid --type "${type}" — expected one of: ${VALID_FILTERS.join(" | ")}`;
    logger.error(message);
    emit(red(message));
    return {
      ok: false,
      implemented: true,
      message,
      reportLines: lines,
      hitCount: 0,
      scannedFileCount: 0,
      outputDir,
    };
  }

  emit(gray(`[artifacts] scanning ${paths.length} path(s) (offline, read-only)`));

  let report: ArtifactScanReport;
  try {
    report = await scanArtifacts(paths, {
      type: type as ArtifactFilter,
      outputDir,
    });
  } catch (err) {
    const message = `artifacts: failed to scan: ${(err as Error).message}`;
    logger.error(message);
    emit(red(message));
    return {
      ok: false,
      implemented: true,
      message,
      reportLines: lines,
      hitCount: 0,
      scannedFileCount: 0,
      outputDir,
    };
  }

  for (const s of report.skipped) {
    emit(yellow(`  skipped ${s.path} — ${s.reason}`));
  }
  for (const w of report.warnings) {
    emit(gray(`  note: ${w}`));
  }

  // Non-sensitive progress line: terminal (verbose) + log file. Counts and
  // paths only — never a phrase, key or other secret value.
  logger.info(
    `artifacts: scanned ${report.scannedFiles.length} file(s), ` +
      `${report.hits.length} secret hit(s)`
  );

  const mnemonicCount = report.hits.filter((h) => h.kind === "mnemonic").length;
  const keyCount = report.hits.length - mnemonicCount;

  // Hit lines: type + location + counts ONLY — the secret CONTENT stays out of
  // the report lines (and out of any log file built from them).
  for (const hit of report.hits) {
    if (hit.kind === "mnemonic") {
      emit(
        green(
          `  + ${hit.artifactType} mnemonic ${hit.wordCount} words` +
            (hit.checksumValid ? " (checksum valid)" : " (checksum INVALID)") +
            `  ${hit.location}  ${hit.sourcePath}`
        )
      );
    } else {
      emit(
        green(`  + ${hit.artifactType} ${hit.format} key  ${hit.location}  ${hit.sourcePath}`)
      );
    }
  }

  emit(
    gray(
      `  scanned ${report.scannedFiles.length} file(s), ` +
        `${report.scannedBytes.toLocaleString()} bytes; ` +
        `${report.hits.length} secret hit(s) ` +
        `(${mnemonicCount} mnemonic(s), ${keyCount} valid key(s))`
    )
  );

  if (report.hits.length > 0) {
    if (outputDir !== undefined) {
      // Secrets live in the output files; the terminal only names them.
      for (const f of report.writtenFiles) {
        emit(gray(`  wrote ${f}`));
      }
      emit(
        yellow(
          "⚠ Output directory contains recovered secrets — secure or wipe after use"
        )
      );
    } else {
      // No output dir: the secrets themselves print to the TERMINAL ONLY
      // (reportSecret never touches the log file).
      for (const hit of report.hits) {
        logger.reportSecret(
          `  ${hit.artifactType} secret: ${hit.kind === "mnemonic" ? hit.phrase : hit.key}`
        );
      }
    }
  }

  const summary =
    report.hits.length > 0
      ? `Found ${report.hits.length} secret hit(s) across ${report.scannedFiles.length} file(s).`
      : "No secrets found in the scanned artifacts.";
  emit(report.hits.length > 0 ? green(summary) : yellow(summary));

  return {
    ok: true,
    implemented: true,
    message: summary,
    reportLines: lines,
    hitCount: report.hits.length,
    scannedFileCount: report.scannedFiles.length,
    outputDir,
  };
}

/** Register `recover artifacts <paths...> [--type <type>] [--output-dir <dir>]`. */
export function registerArtifacts(program: Command): void {
  program
    .command("artifacts")
    .description(
      "Scan secret-bearing artifacts (browser profiles, clipboard history, shell history, password-manager exports, note databases) for BIP-39 mnemonics and raw keys (offline, read-only)"
    )
    .argument(
      "<paths...>",
      "file(s) or director(ies) to scan — artifact type is auto-detected from filename / directory structure / content"
    )
    .option(
      "--type <type>",
      "only scan this artifact type: browser | clipboard | shell | exports | notes | all",
      "all"
    )
    .option(
      "--output-dir <dir>",
      "write recovered secrets to files here (never to the log); without it, secrets print to the terminal only"
    )
    .action((paths: string[], opts: { type?: string; outputDir?: string }, command: Command) => {
      const ctx = buildContextFromCommand(command);
      const type = opts.type ?? "all";
      if (!VALID_FILTERS.includes(type)) {
        ctx.logger.error(
          `artifacts: invalid --type "${type}" — expected one of: ${VALID_FILTERS.join(" | ")}`
        );
        process.exitCode = 1;
        return;
      }
      return runArtifacts({ paths, type, outputDir: opts.outputDir, ctx })
        .then(() => undefined)
        .catch((err: Error) => {
          ctx.logger.error(`artifacts: ${err.message}`);
          process.exitCode = 1;
        });
    });
}
