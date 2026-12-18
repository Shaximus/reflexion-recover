import { spawn, type ChildProcess } from "node:child_process";
import { randomUUID } from "node:crypto";
import { writeFileSync } from "node:fs";
import { join } from "node:path";
import { createRunDir, finalizeEvidence, sensorInfo } from "./evidence.js";
import { interpolate, resolveParams } from "./loader.js";
import { checkTools, missingRequired, type ToolStatus } from "./tool-check.js";
import type { RunResult, Step, StepResult, Workflow } from "./types.js";

export interface RunOptions {
  evidenceRoot: string;
  onOutput?: (stepLabel: string, stream: "stdout" | "stderr", chunk: string) => void;
  spawnImpl?: (cmd: string, opts: { shell: boolean }) => ChildProcess;
  toolCheckImpl?: (workflow: Workflow) => ToolStatus[];
}

function parseTimeout(timeout: string | undefined): number | undefined {
  if (timeout === undefined) return undefined;
  const m = /^(\d+)s$/.exec(timeout.trim());
  if (m === null || m[1] === undefined) return undefined;
  return Number(m[1]) * 1000;
}

function runStep(step: Step, cmd: string, opts: RunOptions): Promise<StepResult> {
  return new Promise((resolve) => {
    const started = Date.now();
    const spawnFn = opts.spawnImpl ?? ((c: string, o: { shell: boolean }) => spawn(c, o));
    const child = spawnFn(cmd, { shell: true });
    let stdout = "";
    let stderr = "";
    let timedOut = false;
    const ms = parseTimeout(step.timeout);
    const timer = ms === undefined ? undefined : setTimeout(() => { timedOut = true; child.kill("SIGKILL"); }, ms);
    child.stdout?.on("data", (d: Buffer) => {
      const s = d.toString();
      stdout += s;
      if (step.stream) opts.onOutput?.(step.label, "stdout", s);
    });
    child.stderr?.on("data", (d: Buffer) => {
      const s = d.toString();
      stderr += s;
      if (step.stream) opts.onOutput?.(step.label, "stderr", s);
    });
    child.on("error", (e) => {
      if (timer !== undefined) clearTimeout(timer);
      resolve({ label: step.label, cmd, status: "failed", exitCode: null, stdout, stderr: `${stderr}${String(e)}`, durationMs: Date.now() - started });
    });
    child.on("close", (code) => {
      if (timer !== undefined) clearTimeout(timer);
      const status = timedOut ? "timeout" : code === 0 ? "ok" : "failed";
      resolve({ label: step.label, cmd, status, exitCode: code, stdout, stderr, durationMs: Date.now() - started });
    });
  });
}

/** Execute a workflow end-to-end: params -> tool check -> steps -> immutable evidence. */
export async function runWorkflow(workflow: Workflow, provided: Record<string, unknown>, opts: RunOptions): Promise<RunResult> {
  const runId = randomUUID();
  const timestamp = new Date().toISOString().replace(/[:.]/g, "-");
  const params = resolveParams(workflow, provided);
  const outdir = createRunDir(opts.evidenceRoot, runId);
  const startedAt = new Date().toISOString();
  const toolStatuses: ToolStatus[] = opts.toolCheckImpl ? opts.toolCheckImpl(workflow) : checkTools(workflow);
  const missing = missingRequired(toolStatuses);
  const steps: StepResult[] = [];
  let status: RunResult["status"] = "completed";
  if (missing.length > 0) {
    status = "aborted";
  } else {
    for (const step of workflow.steps) {
      const cmd = interpolate(step.cmd, { params, outdir, timestamp });
      const result = await runStep(step, cmd, opts);
      steps.push(result);
      if (result.status !== "ok" && !step.skip_on_error) {
        status = "failed";
        break;
      }
    }
  }
  const endedAt = new Date().toISOString();
  const { manifestPath, manifestHash, metadataPath } = finalizeEvidence(outdir, {
    workflowId: workflow.id,
    params: params as Record<string, unknown>,
    startedAt,
    endedAt,
    status,
    sensor: sensorInfo(),
  });
  const result: RunResult = { runId, workflowId: workflow.id, status, steps, outdir, manifestPath, manifestHash, metadataPath, startedAt, endedAt, missingTools: missing.map((m) => m.bin) };
  writeFileSync(join(outdir, "run-result.json"), `${JSON.stringify(result, null, 2)}\n`);
  return result;
}