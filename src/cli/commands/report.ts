// `recover report <session-dir> [--format md|pdf]`
//
// Assembles the client-facing recovery report (guide §5.8) from a session
// directory and renders it to Markdown (and optionally PDF). The recovered
// SECRET material is never read from disk — it is either supplied via a hidden
// prompt (TTY) or omitted — and is ENCRYPTED behind a client-chosen password
// before it is ever written. No plaintext key material lands in the session dir.
//
// OFFLINE ONLY: no network calls (guide §8.3).

import { Command } from "commander";
import { green, red, gray, yellow } from "../colors.js";
import inquirer from "inquirer";

import { generateReport, renderMarkdown, renderPdf, writeReport } from "../../report/generator.js";
import { buildContextFromCommand } from "../context.js";

import type { CliContext } from "../context.js";
import type { ReportInput, RecoveredMaterial } from "../../report/generator.js";

export interface ReportInput2 {
  sessionDir: string;
  format: string;
  protectionPassword?: string;
  recoveredValue?: number | null;
  walletType?: string;
  verifiedAddress?: string;
  status?: "recovered" | "not_recovered" | "in_progress";
  ctx: CliContext;
}

export interface ReportResult {
  ok: boolean;
  format: string;
  markdown: string;
  reportLines: string[];
  error?: string;
}

/** True iff a TTY is present (so we can securely prompt). */
function isTty(): boolean {
  const tty = (process.stdin as unknown as { isTTY?: unknown }).isTTY;
  return typeof tty === "boolean" && tty === true;
}

/** Collect the protection password + (optionally) recovered material. */
async function collectSecrets(
  input: ReportInput2
): Promise<{ protectionPassword: string; recovered?: RecoveredMaterial }> {
  // Explicit flags win.
  if (input.protectionPassword) {
    return { protectionPassword: input.protectionPassword };
  }

  // Non-interactive: cannot safely prompt — produce a report with no sealed
  // credentials (recoveredCredentials === null). Never hang on a non-TTY.
  if (!isTty()) {
    return { protectionPassword: "" };
  }

  // Interactive: hidden prompts so secrets don't echo.
  const prompt: (
    qs: Array<{ type: string; name: string; message: string; default?: unknown }>
  ) => Promise<Record<string, unknown>> = inquirer.prompt as unknown as (
    qs: Array<{ type: string; name: string; message: string; default?: unknown }>
  ) => Promise<Record<string, unknown>>;

  const protectionAnswer = await prompt([
    { type: "password", name: "protectionPassword", message: "Report protection password:" },
  ]);
  const protectionPassword = (protectionAnswer.protectionPassword as string) ?? "";

  const recoveredAnswer = await prompt([
    { type: "password", name: "mnemonic", message: "Recovered mnemonic (leave blank if none):" },
    { type: "password", name: "password", message: "Recovered password (leave blank if none):" },
  ]);
  const recovered: RecoveredMaterial = {
    mnemonic: (recoveredAnswer.mnemonic as string | undefined)?.trim() || null,
    password: (recoveredAnswer.password as string | undefined)?.trim() || undefined,
  };
  return { protectionPassword, recovered };
}

/** Run the report command. */
export async function runReport(input: ReportInput2): Promise<ReportResult> {
  const { sessionDir, format, ctx } = input;
  const lines: string[] = [];
  const emit = (line: string): void => {
    lines.push(line);
    ctx.logger.report(line);
  };

  if (format !== "md" && format !== "pdf") {
    const message = `report: format "${format}" is not supported (md|pdf)`;
    ctx.logger.error(message);
    emit(red(message));
    return { ok: false, format, markdown: "", reportLines: lines, error: message };
  }

  const { protectionPassword, recovered } = await collectSecrets(input);

  const reportInput: ReportInput = {
    sessionDir,
    protectionPassword,
    recovered,
    recoveredValue: input.recoveredValue ?? null,
    walletType: input.walletType,
    verifiedAddress: input.verifiedAddress,
    status: input.status,
  };

  const report = generateReport(reportInput);
  writeReport(report, sessionDir);

  const markdown = renderMarkdown(report);

  emit(green(`Recovery report (${format}) written to ${sessionDir}`));
  if (report.recoveredCredentials) {
    emit(
      yellow(
        "  recovered credentials encrypted behind the protection password (in recovery-credentials.enc)"
      )
    );
  } else {
    emit(gray("  no recovered credentials sealed (none were recovered, or non-interactive)"));
  }
  emit(gray(`  status: ${report.status}  |  total fee: ${report.feeCalculation.totalFee}`));

  if (format === "pdf") {
    const pdfPath = `${sessionDir}/recovery-report.pdf`;
    const ok = await renderPdf(report, pdfPath);
    emit(ok ? green(`  PDF written: ${pdfPath}`) : gray("  PDF skipped (md-to-pdf unavailable; markdown is the primary deliverable)"));
  }

  // Echo the plaintext report (no secret material) to the terminal.
  for (const l of markdown.split("\n")) emit(l);
  return { ok: true, format, markdown, reportLines: lines };
}

/** Register `recover report <session-dir> [--format md|pdf]`. */
export function registerReport(program: Command): void {
  program
    .command("report")
    .description("Generate a recovery report from a session directory")
    .argument("<session-dir>", "path to the session directory")
    .option("--format <fmt>", "report format (md|pdf)", "md")
    .option("--protection-password <pw>", "password to seal recovered credentials (omit to prompt)")
    .option("--value <usd>", "recovered value in USD", (v: string) => Number(v))
    .option("--wallet-type <type>", "wallet type label")
    .option("--verified-address <addr>", "client-provided address the recovery was verified against")
    .option(
      "--status <status>",
      "recovered|not_recovered|in_progress",
      (v: string): "recovered" | "not_recovered" | "in_progress" =>
        v === "recovered" || v === "not_recovered" || v === "in_progress"
          ? v
          : "in_progress"
    )
    .action((sessionDir: string, opts: Record<string, unknown>, command: Command) => {
      const ctx = buildContextFromCommand(command);
      void runReport({
        sessionDir,
        format: typeof opts.format === "string" ? opts.format : "md",
        protectionPassword: typeof opts.protectionPassword === "string" ? opts.protectionPassword : undefined,
        recoveredValue: typeof opts.value === "number" ? opts.value : null,
        walletType: typeof opts.walletType === "string" ? opts.walletType : undefined,
        verifiedAddress: typeof opts.verifiedAddress === "string" ? opts.verifiedAddress : undefined,
        status:
          typeof opts.status === "string"
            ? (opts.status as "recovered" | "not_recovered" | "in_progress")
            : undefined,
        ctx,
      }).catch((err: Error) => {
        ctx.logger.error(`report: ${err.message}`);
        process.exitCode = 1;
      });
    });
}
