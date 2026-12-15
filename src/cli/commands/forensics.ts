// `recover forensics <image> --output <dir>` — carve wallet fragments from a raw
// disk image / file.
//
// OFFLINE ONLY: the carving pipeline is pure local file I/O + byte scanning + the
// shared `detectWallet`. No network access.
//
// The command reads a raw image (never a live block device — imaging a device is
// the operator's job via `recover` / dd elsewhere) and writes candidate wallet
// fragments to the output directory, each annotated with the detected type.

import { Command } from "commander";
import { green, yellow, gray, red } from "../colors.js";

import { carveWalletsFromImage } from "../../forensics/index.js";
import { buildContextFromCommand } from "../context.js";
import type { CliContext } from "../context.js";

export interface ForensicsInput {
  image: string;
  outputDir: string;
  ctx: CliContext;
}

export interface ForensicsResult {
  ok: boolean;
  implemented: boolean;
  message: string;
  reportLines: string[];
  candidateCount: number;
  outputDir: string;
}

/** Run the forensics command: carve wallet fragments from a raw image. */
export async function runForensics(input: ForensicsInput): Promise<ForensicsResult> {
  const { image, outputDir, ctx } = input;
  const { logger } = ctx;
  const lines: string[] = [];

  const emit = (line: string): void => {
    lines.push(line);
    logger.report(line);
  };

  emit(gray(`[forensics] carving "${image}" -> "${outputDir}" (read-only; source untouched)`));

  let result;
  try {
    result = await carveWalletsFromImage(image, outputDir);
  } catch (err) {
    const message = `forensics: failed to carve "${image}": ${(err as Error).message}`;
    logger.error(message);
    emit(red(message));
    return {
      ok: false,
      implemented: true,
      message,
      reportLines: lines,
      candidateCount: 0,
      outputDir,
    };
  }

  const { candidates, scannedBytes, mnemonics, keys } = result;
  emit(
    gray(
      `  scanned ${scannedBytes.toLocaleString()} bytes; ` +
        `${candidates.length} candidate(s)`
    )
  );

  for (const c of candidates) {
    emit(
      green(
        `  + ${c.type}  (confidence ${c.confidence.toFixed(2)})  ` +
          `offset ${c.fragmentStart}  ${c.filename}`
      )
    );
  }

  // Plaintext secret hits — filenames / offsets / word counts only; the secret
  // CONTENT goes into the output-directory files, never into report lines.
  if (mnemonics.length > 0 || keys.length > 0) {
    emit(
      gray(
        `  plaintext secrets: ${mnemonics.length} mnemonic(s), ` +
          `${keys.length} valid key(s)`
      )
    );
    for (const m of mnemonics) {
      emit(
        green(
          `  + mnemonic  ${m.wordCount} words` +
            (m.checksumValid ? " (checksum valid)" : " (checksum INVALID)") +
            `  offset ${m.offset}  ${m.filename}`
        )
      );
    }
    for (const k of keys) {
      emit(
        green(`  + ${k.format} key  offset ${k.offset}  ${k.filename}`)
      );
    }
    emit(
      yellow(
        "⚠ Output directory contains recovered secrets — secure or wipe after use"
      )
    );
  }

  const summary =
    candidates.length > 0
      ? `Found ${candidates.length} candidate wallet fragment(s).`
      : "No wallet fragments detected in the image.";
  emit(candidates.length > 0 ? green(summary) : yellow(summary));

  return {
    ok: true,
    implemented: true,
    message: summary,
    reportLines: lines,
    candidateCount: candidates.length,
    outputDir,
  };
}

/** Register `recover forensics <image> --output <dir>`. */
export function registerForensics(program: Command): void {
  program
    .command("forensics")
    .description("Carve wallet fragments from a raw disk image / file (offline, read-only)")
    .argument("<image>", "path to the raw disk image / file to carve")
    .option("--output <dir>", "directory to write carved candidate fragments (default: <image>.carve)")
    .action((image: string, opts: { output?: string }, command: Command) => {
      const ctx = buildContextFromCommand(command);
      const outputDir = opts.output ?? `${image}.carve`;
      void runForensics({ image, outputDir, ctx }).catch((err: Error) => {
        ctx.logger.error(`forensics: ${err.message}`);
        process.exitCode = 1;
      });
    });
}
