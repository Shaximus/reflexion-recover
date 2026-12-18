// `recover xray <list|check|run|status|report|resolve-irk|correlate>`
//
// Network X-Ray surface (blueprint v3 X7): the CLI face of the workflow engine.
// PASSIVE + MEASUREMENT ONLY: no workflow attacks third-party networks.
//
//   recover xray list                        list the 12 workflow definitions
//   recover xray check <workflow>             tool-presence report with install hints
//   recover xray run <workflow> --param k=v   execute a workflow into the evidence root
//   recover xray status <run-id>              run-metadata + manifest integrity
//   recover xray report <run-id>              per-step results + evidence listing
//   recover xray resolve-irk --irk <hex> --input <file>   RPA resolution (ble-irk-track step)
//   recover xray correlate --evidence <dir> [--out <jsonl>] [--correlations <json>]

import { Command } from "commander";
import { createHash } from "node:crypto";
import { existsSync, mkdirSync, readFileSync, readdirSync, writeFileSync } from "node:fs";
import { homedir } from "node:os";
import { join } from "node:path";
import { green, red, yellow, gray } from "../colors.js";
import { loadWorkflows, resolveParams } from "../../network-xray/loader.js";
import { checkTools, missingRequired } from "../../network-xray/tool-check.js";
import { runWorkflow } from "../../network-xray/runner.js";
import { verifyManifest } from "../../network-xray/evidence.js";
import { resolveRpa, parseKismetApSummary, redact, type AdvEntry } from "../../network-xray/parser.js";
import type { Workflow } from "../../network-xray/types.js";

export function workflowsDir(): string {
  return process.env.XRAY_WORKFLOWS_DIR ?? join(process.cwd(), "src/network-xray/workflows");
}

export function evidenceRoot(): string {
  return process.env.XRAY_EVIDENCE_ROOT ?? join(homedir(), ".reflexion-recover", "xray-evidence");
}

function findWorkflow(id: string): Workflow {
  const wf = loadWorkflows(workflowsDir()).find((w) => w.id === id);
  if (wf === undefined) throw new Error(`unknown workflow: ${id}`);
  return wf;
}

export async function listWorkflows(): Promise<string> {
  const lines = ["id                          category    steps  tools"];
  for (const wf of loadWorkflows(workflowsDir())) {
    lines.push(`${wf.id.padEnd(27)}  ${wf.category.padEnd(11)}  ${String(wf.steps.length).padEnd(6)}  ${wf.tools.map((t) => t.bin).join(",") || "-"}`);
  }
  return lines.join("\n");
}

export async function checkWorkflow(id: string): Promise<string> {
  const wf = findWorkflow(id);
  const statuses = checkTools(wf);
  const lines = [`tools for ${wf.id}:`];
  for (const s of statuses) {
    lines.push(`  ${s.found ? green("✓") : red("✗")} ${s.bin}${s.found ? gray(` (${s.version ?? "?"} at ${s.path ?? "?"})`) : yellow(` MISSING — ${s.installHint}`)}${s.optional ? gray(" [optional]") : ""}`);
  }
  const missing = missingRequired(statuses);
  lines.push(missing.length === 0 ? green("all required tools present") : yellow(`missing required: ${missing.map((m) => m.bin).join(", ")}`));
  return lines.join("\n");
}

export async function runFromCli(id: string, params: Record<string, unknown>): Promise<{ status: string; runId: string; outdir: string }> {
  const wf = findWorkflow(id);
  const resolved = resolveParams(wf, params);
  const result = await runWorkflow(wf, resolved, { evidenceRoot: evidenceRoot() });
  return { status: result.status, runId: result.runId, outdir: result.outdir };
}

export async function statusReport(runId: string): Promise<string> {
  const dir = join(evidenceRoot(), runId);
  const metaPath = join(dir, "run-metadata.json");
  if (!existsSync(metaPath)) throw new Error(`unknown run: ${runId}`);
  const meta = JSON.parse(readFileSync(metaPath, "utf8")) as { workflowId: string; status: string; startedAt: string; endedAt: string; manifestHash: string };
  const integrity = verifyManifest(dir);
  const lines = [
    `run ${runId}`,
    `  workflow: ${meta.workflowId}  status: ${meta.status}`,
    `  window:   ${meta.startedAt} → ${meta.endedAt}`,
    `  manifest: ${meta.manifestHash}`,
    `  integrity: ${integrity.valid ? green("valid") : yellow(`INVALID — ${integrity.changed.join(", ")}`)}`,
  ];
  return lines.join("\n");
}

export async function reportRun(runId: string): Promise<string> {
  const dir = join(evidenceRoot(), runId);
  const metaPath = join(dir, "run-metadata.json");
  if (!existsSync(metaPath)) throw new Error(`unknown run: ${runId}`);
  const meta = JSON.parse(readFileSync(metaPath, "utf8")) as { workflowId: string; status: string };
  const lines = [`report for ${runId} (${meta.workflowId}, ${meta.status}):`, "steps:"];
  const resultPath = join(dir, "run-result.json");
  if (existsSync(resultPath)) {
    const result = JSON.parse(readFileSync(resultPath, "utf8")) as { steps: { label: string; status: string; exitCode: number | null }[] };
    for (const step of result.steps) lines.push(`  ${step.status === "ok" ? green("✓") : red("✗")} ${step.label} (exit ${step.exitCode ?? "null"}, ${step.status})`);
  } else {
    lines.push("  (no step results recorded)");
  }
  const manifest = join(dir, "MANIFEST.sha256");
  if (existsSync(manifest)) {
    for (const line of readFileSync(manifest, "utf8").split("\n").filter((l) => l.length > 0)) lines.push(`  artifact: ${line.split("  ")[1]}`);
  }
  return lines.join("\n");
}

export async function resolveIrk(irk: string, inputPath: string): Promise<string> {
  const raw = JSON.parse(readFileSync(inputPath, "utf8")) as unknown;
  if (!Array.isArray(raw)) throw new Error("resolve-irk input must be a JSON array of {address, prand?}");
  const { resolved, unresolved } = resolveRpa(irk, raw as AdvEntry[]);
  return JSON.stringify({ irk, resolved, unresolved }, null, 2);
}

export async function correlate(evidence: string, outPath?: string, correlationsPath?: string): Promise<string> {
  if (!existsSync(evidence)) throw new Error(`evidence dir missing: ${evidence}`);
  const events: ReturnType<typeof parseKismetApSummary> = [];
  for (const runDir of readdirSync(evidence).sort()) {
    const full = join(evidence, runDir);
    for (const file of readdirSync(full, { recursive: true }).filter((f) => typeof f === "string" && f.endsWith("ap-summary.json")).sort()) {
      const filePath = join(full, file as string);
      const entries = JSON.parse(readFileSync(filePath, "utf8")) as unknown[];
      const hash = createHash("sha256").update(readFileSync(filePath)).digest("hex");
      events.push(...parseKismetApSummary(entries, file as string, hash, `kismet-${runDir}`));
    }
  }
  const timeline = events.map((e) => JSON.stringify(e)).join("\n");
  if (outPath !== undefined) {
    mkdirSync(join(outPath, ".."), { recursive: true });
    writeFileSync(outPath, `${timeline}\n`);
  }
  const byIdentity = new Map<string, number>();
  for (const e of events) byIdentity.set(e.claimed_identity, (byIdentity.get(e.claimed_identity) ?? 0) + 1);
  const correlations: { type: string; detail: string }[] = [];
  for (const [identity, count] of byIdentity) {
    if (count > 1) correlations.push({ type: "identity-repeat", detail: `${identity} seen ${count}x across runs` });
    const firstOctet = Number.parseInt(identity.slice(0, 2), 16);
    if ((firstOctet & 0x02) !== 0) correlations.push({ type: "locally-administered-bssid", detail: `${identity} has the locally-administered bit set (spoof or randomized identity)` });
  }
  if (correlationsPath !== undefined) {
    mkdirSync(join(correlationsPath, ".."), { recursive: true });
    writeFileSync(correlationsPath, `${JSON.stringify(correlations, null, 2)}\n`);
  }
  return redact(`correlated ${events.length} events; ${correlations.length} correlations`);
}



export function registerXray(program: Command): void {
  const xray = program.command("xray").description("Network X-Ray: passive capture + measurement workflows");
  xray.command("list").description("list workflow definitions").action(async () => {
    console.log(await listWorkflows());
  });
  xray.command("check <workflow>").description("tool-presence report").action(async (id: string) => {
    console.log(await checkWorkflow(id));
  });
  xray.command("run <workflow>").description("execute a workflow into the evidence root")
    .option("--param <kv>", "repeatable key=value parameter", (v: string, prev: string[]) => [...prev, v], [] as string[])
    .action(async (id: string, opts: { param: string[] }) => {
      const params: Record<string, unknown> = {};
      for (const kv of opts.param) {
        const eq = kv.indexOf("=");
        if (eq > 0) params[kv.slice(0, eq)] = kv.slice(eq + 1);
      }
      const result = await runFromCli(id, params);
      console.log(`${result.status} run=${result.runId} outdir=${result.outdir}`);
      if (result.status !== "completed") process.exitCode = 1;
    });
  xray.command("status <run-id>").description("run metadata + manifest integrity").action(async (runId: string) => {
    console.log(await statusReport(runId));
  });
  xray.command("report <run-id>").description("per-step results + evidence listing").action(async (runId: string) => {
    console.log(await reportRun(runId));
  });
  xray.command("resolve-irk").description("resolve RPAs against an IRK")
    .requiredOption("--irk <hex>").requiredOption("--input <file>")
    .action(async (opts: { irk: string; input: string }) => {
      console.log(await resolveIrk(opts.irk, opts.input));
    });
  xray.command("correlate").description("normalize + cross-reference evidence runs")
    .option("--evidence <dir>").option("--out <jsonl>").option("--correlations <json>")
    .action(async (opts: { evidence?: string; out?: string; correlations?: string }) => {
      const dir = opts.evidence ?? evidenceRoot();
      console.log(await correlate(dir, opts.out, opts.correlations));
    });
}