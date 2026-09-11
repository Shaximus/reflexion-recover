// `recover forensics <image>` — STUB (guide Phase 3).
//
// The command EXISTS and is REGISTERED so the operator entry point is complete
// (`recover forensics`), but forensic carving of a raw disk image is not yet
// implemented. This module only prints that clearly and is a no-op otherwise.
//
// OFFLINE ONLY.

import { Command } from "commander";
import { yellow } from "../colors.js";

import { buildContextFromCommand } from "../context.js";

import type { CliContext } from "../context.js";

export interface ForensicsInput {
  image: string;
  ctx: CliContext;
}

export interface ForensicsResult {
  ok: boolean;
  implemented: boolean;
  message: string;
  reportLines: string[];
}

/** Run the forensics command — currently a stub that reports Phase 3. */
export async function runForensics(input: ForensicsInput): Promise<ForensicsResult> {
  const { image, ctx } = input;
  const message = "forensic carving not yet implemented (Phase 3)";
  const lines: string[] = [];
  const line = `${image}: ${message}`;
  lines.push(line);
  ctx.logger.report(yellow(line));
  return { ok: true, implemented: false, message, reportLines: lines };
}

/** Register `recover forensics <image>` (stub — Phase 3). */
export function registerForensics(program: Command): void {
  program
    .command("forensics")
    .description("Forensic carving of a disk image (not yet implemented — Phase 3)")
    .argument("<image>", "path to a disk image / raw device")
    .action((image: string, _opts: unknown, command: Command) => {
      const ctx = buildContextFromCommand(command);
      void runForensics({ image, ctx }).catch((err: Error) => {
        ctx.logger.error(`forensics: ${err.message}`);
        process.exitCode = 1;
      });
    });
}
