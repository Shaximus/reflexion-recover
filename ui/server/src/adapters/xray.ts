// Network X-Ray job runner (blueprint v3 X8 adapter side).
//
// Wraps the workflow engine in the existing JobService contract so xray runs
// appear in the jobs UI, stream over /api/jobs/:id/events, and can be cancelled.
// Step output rides custom SSE events {event:"xray", data:{step, stream, chunk}}.

import { join } from "node:path";
import type { JobContext, JobOutcome, JobRunner } from "../types.js";
import type { SseBroadcaster } from "../jobs/broadcaster.js";
import { loadWorkflows } from "../../../../src/network-xray/loader.js";
import { checkTools, missingRequired } from "../../../../src/network-xray/tool-check.js";
import { runWorkflow } from "../../../../src/network-xray/runner.js";

export function xrayWorkflowsDir(): string {
  return process.env.XRAY_WORKFLOWS_DIR ?? join(process.cwd(), "src/network-xray/workflows");
}

export function xrayEvidenceRoot(): string {
  return process.env.XRAY_EVIDENCE_ROOT ?? join(process.env.HOME ?? "/root", ".reflexion-recover", "xray-evidence");
}

export function buildXrayRunner(broadcaster: SseBroadcaster): JobRunner {
  return {
    capability: "xray",
    async run(ctx: JobContext): Promise<JobOutcome> {
      const started = Date.now();
      const workflowId = typeof ctx.params["workflow"] === "string" ? ctx.params["workflow"] : "";
      const wf = loadWorkflows(xrayWorkflowsDir()).find((w) => w.id === workflowId);
      if (wf === undefined) {
        return { status: "failed", summary: { found: false, elapsedMs: Date.now() - started }, error: `unknown workflow: ${workflowId}` };
      }
      const missing = missingRequired(checkTools(wf));
      if (missing.length > 0) {
        return { status: "failed", summary: { found: false, elapsedMs: Date.now() - started }, error: `missing required tools: ${missing.map((m) => m.bin).join(", ")}` };
      }
      const params: Record<string, unknown> = { ...ctx.params };
      delete params["workflow"];
      const result = await runWorkflow(wf, params, {
        evidenceRoot: xrayEvidenceRoot(),
        onOutput: (label, stream, chunk) => broadcaster.publish(ctx.jobId, { event: "xray", data: { step: label, stream, chunk } }),
      });
      broadcaster.publish(ctx.jobId, {
        event: "xray",
        data: { step: "done", stream: "status", chunk: JSON.stringify({ runId: result.runId, status: result.status, outdir: result.outdir, manifestHash: result.manifestHash, missingTools: result.missingTools }) },
      });
      const elapsedMs = Date.now() - started;
      if (result.status === "completed") {
        return { status: "found", summary: { found: true, elapsedMs } };
      }
      return { status: "failed", summary: { found: false, elapsedMs }, error: `workflow ended ${result.status}` };
    },
  };
}