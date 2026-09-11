// `recover report <session-dir> --format md` — STUB (guide Phase 2).
//
// Produces a BASIC markdown recovery report from a session directory. The full
// report generator (with encrypted credentials, fee calc, and audit trail per
// the RecoveryReport contract) is Phase 2; this command's contract is to emit
// a well-formed markdown skeleton from whatever a session dir holds.
//
// OFFLINE ONLY. No network access.

import { Command } from "commander";
import { green, red } from "../colors.js";
import { readdirSync, readFileSync } from "node:fs";

import { buildContextFromCommand } from "../context.js";

import type { CliContext } from "../context.js";

export interface ReportInput {
  sessionDir: string;
  format: string;
  ctx: CliContext;
}

export interface ReportResult {
  ok: boolean;
  format: string;
  markdown: string;
  reportLines: string[];
  error?: string;
}

/** Read a crack checkpoint's candidates-tested count from a session dir. */
function readCrackCheckpoint(sessionDir: string): { candidatesTested: number; updatedAt: string } | null {
  try {
    const files = readdirSync(sessionDir);
    const cp = files.find((f) => f.endsWith("checkpoint.json"));
    if (!cp) return null;
    const raw = JSON.parse(readFileSync(`${sessionDir}/${cp}`, "utf8")) as Record<string, unknown>;
    const n = typeof raw.candidatesTested === "number" ? raw.candidatesTested : 0;
    const t = typeof raw.updatedAt === "string" ? raw.updatedAt : "";
    return { candidatesTested: n, updatedAt: t };
  } catch {
    return null;
  }
}

/** Build the (stub) markdown report from a session dir. */
export function buildMarkdownReport(sessionDir: string, generatedAt = new Date().toISOString()): string {
  const cp = readCrackCheckpoint(sessionDir);
  const lines: string[] = [];
  lines.push("# Recovery Report");
  lines.push("");
  lines.push(`- **Session:** \`${sessionDir}\``);
  lines.push(`- **Generated:** ${generatedAt}`);
  lines.push(`- **Status:** ${cp ? "in_progress" : "unknown"}`);
  if (cp) {
    lines.push(`- **Candidates tested:** ${cp.candidatesTested}`);
    if (cp.updatedAt) lines.push(`- **Last update:** ${cp.updatedAt}`);
  }
  lines.push("");
  lines.push(
    "> Basic report only. The full report generator (encrypted credentials, fee"
  );
  lines.push("> calculation, and audit trail) is Phase 2. No secret material is" );
  lines.push("> emitted here — a found password/mnemonic is never written to a" );
  lines.push("> report on disk (guide §8.4).");
  return lines.join("\n");
}

/** Run the report command: emit a basic markdown recovery report. */
export async function runReport(input: ReportInput): Promise<ReportResult> {
  const { sessionDir, format, ctx } = input;
  const lines: string[] = [];

  const emit = (line: string): void => {
    lines.push(line);
    ctx.logger.report(line);
  };

  if (format !== "md") {
    const message = `report: format "${format}" is not supported (only "md" in this stub)`;
    ctx.logger.error(message);
    emit(red(message));
    return { ok: false, format, markdown: "", reportLines: lines, error: message };
  }

  const markdown = buildMarkdownReport(sessionDir);
  emit(green(`Recovery report (${format}):\n`));
  // Emit each markdown line verbatim.
  for (const l of markdown.split("\n")) emit(l);
  return { ok: true, format, markdown, reportLines: lines };
}

/** Register `recover report <session-dir> --format md`. */
export function registerReport(program: Command): void {
  program
    .command("report")
    .description("Generate a recovery report from a session directory")
    .argument("<session-dir>", "path to the session directory")
    .option("--format <fmt>", "report format", "md")
    .action((sessionDir: string, opts: Record<string, unknown>, command: Command) => {
      const ctx = buildContextFromCommand(command);
      void runReport({
        sessionDir,
        format: typeof opts.format === "string" ? opts.format : "md",
        ctx,
      }).catch((err: Error) => {
        ctx.logger.error(`report: ${err.message}`);
        process.exitCode = 1;
      });
    });
}
