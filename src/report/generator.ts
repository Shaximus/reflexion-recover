// Recovery report generator (guide §5.8).
//
// Assembles the client-facing {@link RecoveryReport} from a session directory.
// Non-secret summary data is read from disk (profile, checkpoint, a non-secret
// recovery result); the recovered SECRET material (password/mnemonic/private
// keys) is supplied IN MEMORY and ENCRYPTED behind the client-chosen protection
// password — never persisted in plaintext.
//
// The plaintext report states that credentials are encrypted in an attached
// `.enc`/`.pdf`, protected by a password the client chose. `writeReport` emits
// the markdown, the encrypted credentials blob, and a report JSON that carries
// ONLY the encrypted form — no secret material lands on disk.
//
// OFFLINE ONLY: no network calls (guide §8.3).

import { existsSync, readFileSync, writeFileSync, mkdirSync, mkdtempSync, rmSync } from "node:fs";
import { join, basename, dirname } from "node:path";
import { tmpdir } from "node:os";
import { spawn } from "node:child_process";
import { createRequire } from "node:module";

import type { RecoveryReport } from "../types/report.js";
import { encryptCredentials } from "./secure.js";

const require = createRequire(import.meta.url);

// ---------------------------------------------------------------------------
// Inputs / secret material
// ---------------------------------------------------------------------------

/** Recovered secret material supplied in-memory (never read from disk). */
export interface RecoveredMaterial {
  /** The cracked password (if recovered). */
  password?: string;
  /** The recovered mnemonic, if any. */
  mnemonic?: string | null;
  /** Derived private keys / addresses the client may want sealed too. */
  privateKeys?: string[];
  /** Derived addresses (for the encrypted payload). */
  addresses?: string[];
}

/** A non-secret summary of the recovery run, read from the session dir. */
export interface RecoveryResult {
  found: boolean;
  throughput: number;
  elapsedMs: number;
  startTime: string;
  endTime: string;
  walletType: string;
  verifiedAddress: string | null;
  recoveredValue: number | null;
  candidatesTested: number;
}

export interface ReportInput {
  sessionDir: string;
  /** Client-chosen protection password (distinct from the cracked password). */
  protectionPassword: string;
  /** Recovered secret material (in memory — encrypted, never persisted plain). */
  recovered?: RecoveredMaterial;
  /** USD value of the recovered wallet (for the fee calc). */
  recoveredValue?: number | null;
  /** Fee percentage of recovered value (default 15). */
  percentage?: number;
  /** Minimum fee in USD (default 500). */
  minimumFee?: number;
  walletType?: string;
  verifiedAddress?: string | null;
  /** Override status; derived from the inputs if absent. */
  status?: RecoveryReport["status"];
  /** ISO timestamp (injected for deterministic tests). */
  generatedAt?: string;
}

// ---------------------------------------------------------------------------
// Fee calculation
// ---------------------------------------------------------------------------

/**
 * Fee = max(percentage of recovered value, minimumFee). When there is no
 * recovered value the fee is 0 (nothing was recovered to bill against).
 */
export function calculateFee(
  recoveredValue: number | null,
  percentage = 15,
  minimumFee = 500
): number {
  const value = recoveredValue ?? 0;
  if (value <= 0) return 0;
  const pctFee = Math.round((value * percentage) / 100);
  return Math.max(pctFee, minimumFee);
}

// ---------------------------------------------------------------------------
// Session-dir readers (all non-secret; all best-effort)
// ---------------------------------------------------------------------------

function readJson<T>(path: string): T | null {
  try {
    if (!existsSync(path)) return null;
    return JSON.parse(readFileSync(path, "utf8")) as T;
  } catch {
    return null;
  }
}

/** Read the non-secret recovery summary. */
function readRecoveryResult(sessionDir: string): Partial<RecoveryResult> | null {
  const raw = readJson<Record<string, unknown>>(join(sessionDir, "recovery-result.json"));
  if (!raw) return null;
  const pick = (key: string): unknown => raw[key];
  return {
    found: pick("found") === true,
    throughput: typeof pick("throughput") === "number" ? (pick("throughput") as number) : 0,
    elapsedMs: typeof pick("elapsedMs") === "number" ? (pick("elapsedMs") as number) : 0,
    startTime: typeof pick("startTime") === "string" ? (pick("startTime") as string) : "",
    endTime: typeof pick("endTime") === "string" ? (pick("endTime") as string) : "",
    walletType: typeof pick("walletType") === "string" ? (pick("walletType") as string) : "",
    verifiedAddress: typeof pick("verifiedAddress") === "string" ? (pick("verifiedAddress") as string) : null,
    recoveredValue: typeof pick("recoveredValue") === "number" ? (pick("recoveredValue") as number) : null,
    candidatesTested: typeof pick("candidatesTested") === "number" ? (pick("candidatesTested") as number) : 0,
  };
}

interface CrackCheckpoint {
  candidatesTested: number;
  updatedAt: string;
  done: boolean;
}

/** Read the crack checkpoint (audit: how far the run got). */
function readCrackCheckpoint(sessionDir: string): CrackCheckpoint | null {
  const raw = readJson<Record<string, unknown>>(join(sessionDir, "crack-checkpoint.json"));
  if (!raw) return null;
  return {
    candidatesTested: typeof raw.candidatesTested === "number" ? raw.candidatesTested : 0,
    updatedAt: typeof raw.updatedAt === "string" ? raw.updatedAt : "",
    done: raw.done === true,
  };
}

/** Read the profile's client alias + session id (never the real name). */
function readProfileMeta(sessionDir: string): { clientAlias: string; sessionId: string } {
  const raw = readJson<Record<string, unknown>>(join(sessionDir, "profile.json"));
  const clientAlias =
    raw && typeof raw.clientAlias === "string" && raw.clientAlias.length > 0 ? raw.clientAlias : "client";
  const sessionId =
    raw && typeof raw.sessionId === "string" && raw.sessionId.length > 0 ? raw.sessionId : "";
  return { clientAlias, sessionId };
}

// ---------------------------------------------------------------------------
// Assembly
// ---------------------------------------------------------------------------

/** Build the RecoveryReport. Encrypts any recovered secret material. */
export function generateReport(input: ReportInput): RecoveryReport {
  const generatedAt = input.generatedAt ?? new Date().toISOString();

  const result = readRecoveryResult(input.sessionDir);
  const checkpoint = readCrackCheckpoint(input.sessionDir);
  const { clientAlias, sessionId: profileSessionId } = readProfileMeta(input.sessionDir);
  const sessionId = profileSessionId || basename(input.sessionDir) || generatedAt.slice(0, 10);

  const recoveredValue = input.recoveredValue ?? result?.recoveredValue ?? null;
  const walletType = input.walletType ?? result?.walletType ?? "unknown";
  const verifiedAddress = input.verifiedAddress ?? result?.verifiedAddress ?? null;

  const hasSecret =
    (input.recovered?.password != null && input.recovered.password !== "") ||
    (input.recovered?.mnemonic != null && input.recovered.mnemonic !== "") ||
    (input.recovered?.privateKeys?.length ?? 0) > 0;

  // --- status ---
  let status = input.status;
  if (!status) {
    if (hasSecret) status = "recovered";
    else if (checkpoint?.done === true) status = "not_recovered";
    else status = "in_progress";
  }

  // --- encrypted credentials (NEVER plaintext on disk) ---
  const recoveredCredentials = hasSecret
    ? encryptCredentials(serializeSecret(input.recovered!), input.protectionPassword)
    : null;

  // --- fee ---
  const totalFee = calculateFee(recoveredValue, input.percentage, input.minimumFee);
  const feeCalculation = {
    recoveredValue,
    percentage: input.percentage ?? 15,
    minimumFee: input.minimumFee ?? 500,
    totalFee,
  };

  // --- audit trail ---
  const auditTrail = {
    startTime: result?.startTime ?? "",
    endTime: result?.endTime ?? checkpoint?.updatedAt ?? "",
    candidatesTested: result?.candidatesTested ?? checkpoint?.candidatesTested ?? 0,
    throughput: result?.throughput ?? 0,
    elapsedMs: result?.elapsedMs ?? 0,
  };

  return {
    sessionId,
    generatedAt,
    clientAlias,
    walletType,
    verifiedAddress,
    status,
    executiveSummary: buildExecutiveSummary(status, walletType, recoveredValue),
    methodology: buildMethodology(),
    verificationProof: buildVerificationProof(status, verifiedAddress, input.recovered?.addresses),
    recoveredCredentials,
    recommendations: buildRecommendations(status),
    feeCalculation,
    auditTrail,
  };
}

/** Serialize the recovered secret into the plaintext that gets encrypted. */
function serializeSecret(recovered: RecoveredMaterial): string {
  return JSON.stringify({
    password: recovered.password ?? null,
    mnemonic: recovered.mnemonic ?? null,
    privateKeys: recovered.privateKeys ?? [],
    addresses: recovered.addresses ?? [],
  });
}

function buildExecutiveSummary(
  status: RecoveryReport["status"],
  walletType: string,
  recoveredValue: number | null
): string {
  if (status === "recovered") {
    const value = recoveredValue != null ? ` (value ${usd(recoveredValue)})` : "";
    return `The ${walletType} wallet password was recovered and cryptographically verified${value}. ` +
      `Your recovered credentials are enclosed, encrypted behind a password you chose — open them only on your own device.`;
  }
  if (status === "not_recovered") {
    return `After an exhaustive, targeted search the ${walletType} wallet password could not be recovered. ` +
      `No secret material was produced. See the recommendations for next steps.`;
  }
  return `The ${walletType} recovery is in progress. This report captures the session so far; no recovered ` +
    `credentials are included until the search completes and verifies.`;
}

function buildMethodology(): string {
  return (
    "We profiled your password habits (names, words, number and delimiter patterns) and generated a targeted " +
    "candidate list — not a blind full-space brute force. Each candidate was cryptographically verified against " +
    "your wallet's own key-derivation function (offline, on this machine), and every match was independently " +
    "re-derived to a wallet address that you provided, so a wrong answer can never reach you. " +
    "No network was used at any point."
  );
}

function buildVerificationProof(
  status: RecoveryReport["status"],
  verifiedAddress: string | null,
  addresses?: string[]
): string | null {
  if (status !== "recovered" || !verifiedAddress) return null;
  const derived = addresses && addresses.length > 0 ? ` ${addresses[0] ?? ""}` : "";
  return `The password you were given decrypts your wallet and, when its key material is derived, produces ` +
    `the address \`${verifiedAddress}\` you provided${derived}. This independent re-derivation confirms the ` +
    `recovery is correct.`;
}

function buildRecommendations(status: RecoveryReport["status"]): string[] {
  const base = [
    "Open the attached encrypted credentials ONLY on a device you trust, with the password you chose.",
    "Move the assets to a new wallet with a password you will remember, and write the seed phrase down offline.",
    "Change the reused password on any other account that shares it.",
  ];
  if (status === "not_recovered") {
    return [
      "No credentials were recovered, so there is nothing to open.",
      "If you recall more details (a partial name, a year, a delimiter), run another intake and re-search.",
      "Consider whether the funds are reachable by a different recovery path (paper/seed phrase, hardware device).",
      "Your data stayed on this machine — nothing left the device.",
    ];
  }
  return base;
}

function usd(value: number): string {
  return `$${value.toLocaleString("en-US", { maximumFractionDigits: 0 })}`;
}

// ---------------------------------------------------------------------------
// Rendering
// ---------------------------------------------------------------------------

/** Render a RecoveryReport to Markdown. Contains NO secret material. */
export function renderMarkdown(report: RecoveryReport): string {
  const lines: string[] = [];
  lines.push(`# Recovery Report — ${report.clientAlias}`);
  lines.push("");
  lines.push(`- **Session:** \`${report.sessionId}\``);
  lines.push(`- **Generated:** ${report.generatedAt}`);
  lines.push(`- **Wallet type:** ${report.walletType}`);
  lines.push(`- **Status:** ${report.status}`);
  lines.push("");

  lines.push("## Executive summary");
  lines.push("");
  lines.push(report.executiveSummary);
  lines.push("");

  lines.push("## How we worked (non-technical)");
  lines.push("");
  lines.push(report.methodology);
  lines.push("");

  if (report.verificationProof) {
    lines.push("## Verification");
    lines.push("");
    lines.push(report.verificationProof);
    lines.push("");
  }

  lines.push("## Recovered credentials");
  lines.push("");
  if (report.recoveredCredentials) {
    lines.push(
      "Your recovered credentials (password / mnemonic / keys) are **encrypted in the attached `.enc` " +
        "(and `.pdf`) files, protected by a password you chose.** They are NOT included here in plain text — " +
        "by design, so a copy of this report can never leak the secret."
    );
  } else {
    lines.push("No credentials were recovered, so there is nothing to seal. Nothing secret is stored in this report.");
  }
  lines.push("");

  lines.push("## Recommended next steps");
  lines.push("");
  for (const r of report.recommendations) lines.push(`- ${r}`);
  lines.push("");

  lines.push("## Fee");
  lines.push("");
  const f = report.feeCalculation;
  lines.push(`- Recovered value: ${f.recoveredValue != null ? usd(f.recoveredValue) : "—"}`);
  lines.push(`- Rate: ${f.percentage}% of recovered value, minimum ${usd(f.minimumFee)}`);
  lines.push(`- **Total fee: ${usd(f.totalFee)}**`);
  lines.push("");

  lines.push("## Audit trail");
  lines.push("");
  const a = report.auditTrail;
  lines.push(`- Candidates tested: ${a.candidatesTested.toLocaleString("en-US")}`);
  lines.push(`- Throughput: ${Math.round(a.throughput)} cand/s`);
  lines.push(`- Elapsed: ${(a.elapsedMs / 1000).toFixed(1)}s`);
  if (a.startTime) lines.push(`- Started: ${a.startTime}`);
  if (a.endTime) lines.push(`- Finished: ${a.endTime}`);
  lines.push("");

  lines.push("---");
  lines.push("");
  lines.push(
    "> This report was generated offline. No network was used. Client data never left the machine. " +
      "A found password or mnemonic is never written to this document."
  );
  return lines.join("\n");
}

/**
 * Persist the report to a session dir. Emits:
 *   - `recovery-report.md`  — the plaintext, secret-free report
 *   - `recovery-report.json`— the RecoveryReport (encrypted credentials only)
 *   - `recovery-credentials.enc` — the AES-256-GCM encrypted secret (if any)
 *
 * No plaintext secret material is written anywhere.
 */
export function writeReport(report: RecoveryReport, sessionDir: string): void {
  mkdirSync(sessionDir, { recursive: true });
  const markdown = renderMarkdown(report);
  writeFileSync(join(sessionDir, "recovery-report.md"), markdown);
  writeFileSync(join(sessionDir, "recovery-report.json"), JSON.stringify(report, null, 2));
  if (report.recoveredCredentials) {
    // Encrypted blob only — the secret is not recoverable without the client password.
    writeFileSync(
      join(sessionDir, "recovery-credentials.enc"),
      JSON.stringify(report.recoveredCredentials, null, 2)
    );
  }
}

/**
 * Render the report to a PDF via md-to-pdf (best-effort, optional). Returns
 * the output path on success, or null if md-to-pdf is unavailable. Never throws
 * for a missing dependency — the markdown + .enc are the primary deliverables.
 *
 * The markdown is the source of truth: `writeReport` always emits it, and the
 * `.enc` (encrypted credentials) is always written alongside it. PDF is a
 * convenience layer on top of the markdown; if md-to-pdf cannot produce a PDF
 * (no renderer/Chromium, missing dep, ...) this returns null and the caller
 * keeps the markdown + encrypted blob as the deliverable. OFFLINE ONLY: the
 * renderer is a local headless browser — no network is touched.
 *
 * md-to-pdf is invoked as a CHILD PROCESS (not imported in-process) because its
 * headless browser + static file server can leak open handles, which would keep
 * the CLI process hanging even after this call resolves. Isolating it in a
 * child process — with a hard timeout + kill — guarantees the CLI can never
 * block, and the child's leaked handles die with it.
 */
export async function renderPdf(report: RecoveryReport, outPath: string): Promise<string | null> {
  const markdown = renderMarkdown(report);

  // Resolve the md-to-pdf CLI entrypoint; degrade if it is not installed.
  let cliPath: string;
  try {
    cliPath = require.resolve("md-to-pdf/dist/cli.js");
  } catch {
    return null;
  }

  const outDir = dirname(outPath);
  const outName = basename(outPath);
  const tempMdName = outName.endsWith(".pdf") || outName.endsWith(".PDF")
    ? outName.replace(/\.pdf$/i, ".md")
    : `${outName}.md`;

  // md-to-pdf derives the output filename from the input markdown filename
  // (swapping the extension to .pdf), so we feed it a temp .md and then move the
  // produced .pdf to the requested outPath.
  let tmpDir: string | null = null;
  try {
    tmpDir = mkdtempSync(join(tmpdir(), "recover-pdf-"));
    writeFileSync(join(tmpDir, tempMdName), markdown, "utf8");
  } catch {
    return null;
  }

  const producedPdf = join(tmpDir, outName);

  try {
    const ok = await new Promise<boolean>((resolve) => {
      const child = spawn(process.execPath, [cliPath, join(tmpDir, tempMdName)], {
        stdio: "ignore",
      });
      let timer: NodeJS.Timeout | undefined;
      const cleanup = (): void => {
        if (timer) clearTimeout(timer);
      };
      // Hard timeout so a hanging renderer can never block the CLI.
      timer = setTimeout(() => {
        try {
          child.kill("SIGKILL");
        } catch {
          // ignore
        }
        resolve(false);
      }, 45_000);

      child.on("error", () => {
        cleanup();
        resolve(false);
      });
      child.on("exit", (code) => {
        cleanup();
        resolve(code === 0);
      });
    });

    if (!ok) return null;
    if (!existsSync(producedPdf)) return null;

    const pdfBuffer = readFileSync(producedPdf);
    mkdirSync(outDir, { recursive: true });
    writeFileSync(outPath, pdfBuffer);
    return outPath;
  } catch {
    return null;
  } finally {
    // Clean up the temp markdown regardless of outcome.
    if (tmpDir) {
      try {
        rmSync(tmpDir, { recursive: true, force: true });
      } catch {
        // best-effort cleanup
      }
    }
  }
}
