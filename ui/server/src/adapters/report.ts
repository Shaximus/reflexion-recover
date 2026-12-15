/// <reference path="../../../../src/cli/inquirer-shim.d.ts" />
import type { Writable } from "node:stream";
import { runReport, type ReportResult } from "../../../../src/cli/commands/report.js";
import { createQuietContext } from "../cli-context.js";
import type { UiConfig } from "../types.js";

export interface ReportSyncInput {
  sessionDir: string;
  format: "md" | "pdf";
  protectionPassword?: string;
  walletType?: string;
  verifiedAddress?: string;
  status?: "recovered" | "not_recovered" | "in_progress";
}

/**
 * Run the report command against an already-resolved, absolute session
 * directory. The server is non-interactive: runReport's collectSecrets takes
 * the `protectionPassword` when supplied and otherwise produces an unsealed
 * report (the interactive hidden-prompt path never runs here, and a report
 * with no recovered material is never sealed regardless). The report
 * markdown is the client deliverable — not secret — so the ReportResult is
 * returned verbatim; the UI never persists it.
 */
export async function runReportSync(cfg: UiConfig, input: ReportSyncInput): Promise<ReportResult> {
  const { ctx } = createQuietContext(cfg.sessionDir);
  try {
    return await runReport({ ...input, ctx });
  } finally {
    (ctx.out as unknown as Writable).destroy();
  }
}
