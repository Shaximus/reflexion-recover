// Network X-Ray REST surface (blueprint v3 X8): workflow catalog + tool status,
// run dispatch through the JobService, job status proxy, evidence browsing.

import { existsSync, readFileSync, readdirSync, statSync } from "node:fs";
import { join } from "node:path";
import { Hono } from "hono";
import { z } from "zod";
import { loadWorkflows, resolveParams } from "../../../../src/network-xray/loader.js";
import { checkTools, missingRequired } from "../../../../src/network-xray/tool-check.js";
import type { JobService } from "../jobs/runner.js";
import { xrayEvidenceRoot } from "../adapters/xray.js";

const runSchema = z.object({
  workflow: z.string().min(1),
  params: z.record(z.unknown()).default({}),
});

export function xrayRoutes(svc: JobService): Hono {
  const app = new Hono();
  const dir = process.env.XRAY_WORKFLOWS_DIR ?? join(process.cwd(), "src/network-xray/workflows");

  app.get("/api/xray/workflows", (c) => {
    const workflows = loadWorkflows(dir).map((wf) => {
      const statuses = checkTools(wf);
      return {
        id: wf.id,
        name: wf.name,
        description: wf.description,
        category: wf.category,
        params: wf.params,
        tools: statuses.map((t) => ({ bin: t.bin, found: t.found, optional: t.optional, installHint: t.installHint })),
        missingRequired: missingRequired(statuses).map((m) => m.bin),
      };
    });
    return c.json({ workflows });
  });

  app.get("/api/xray/workflows/:id", (c) => {
    const wf = loadWorkflows(dir).find((w) => w.id === c.req.param("id"));
    if (wf === undefined) return c.json({ error: { code: "not-found", message: "unknown workflow" } }, 404);
    const statuses = checkTools(wf);
    const missing = missingRequired(statuses);
    return c.json({
      workflow: {
        id: wf.id,
        name: wf.name,
        description: wf.description,
        category: wf.category,
        params: wf.params,
        steps: wf.steps.map((s) => ({ label: s.label, timeout: s.timeout ?? null, stream: s.stream, skip_on_error: s.skip_on_error, requires_root: s.requires_root })),
        outputs: wf.outputs,
      },
      tools: statuses.map((t) => ({ bin: t.bin, pkg: t.pkg, found: t.found, version: t.version, optional: t.optional, installHint: t.installHint })),
      missingRequired: missing.map((m) => m.bin),
    });
  });

  app.post("/api/xray/run", async (c) => {
    const body = await c.req.json().catch(() => null);
    const parsed = runSchema.safeParse(body);
    if (!parsed.success) return c.json({ error: { code: "bad-request", message: parsed.error.message } }, 400);
    const { workflow, params } = parsed.data;
    const wf = loadWorkflows(dir).find((w) => w.id === workflow);
    if (wf === undefined) return c.json({ error: { code: "not-found", message: `unknown workflow: ${workflow}` } }, 404);
    // Validate at the trust boundary: a parameter that fails its type/pattern never becomes a job
    // (the engine re-validates before it builds a command, so this is fail-fast, not the only gate).
    try {
      resolveParams(wf, params);
    } catch (err) {
      return c.json({ error: { code: "bad-request", message: err instanceof Error ? err.message : String(err) } }, 400);
    }
    try {
      const rec = svc.start("xray", { workflow, ...params });
      return c.json({ job: rec }, 202);
    } catch (err) {
      return c.json({ error: { code: "internal", message: err instanceof Error ? err.message : String(err) } }, 500);
    }
  });

  app.get("/api/xray/status/:jobId", (c) => {
    const rec = svc.get(c.req.param("jobId"));
    if (rec === null) return c.json({ error: { code: "not-found", message: "unknown job" } }, 404);
    return c.json({ job: rec });
  });

  app.get("/api/xray/evidence/:runId", (c) => {
    const runId = c.req.param("runId");
    const runDir = join(xrayEvidenceRoot(), runId);
    if (!existsSync(runDir)) return c.json({ error: { code: "not-found", message: "unknown run" } }, 404);
    const files = readdirSync(runDir, { withFileTypes: true })
      .filter((e) => e.isFile())
      .map((e) => ({ name: e.name, size: statSync(join(runDir, e.name)).size }));
    return c.json({ runId, files });
  });

  app.get("/api/xray/evidence/:runId/:file", (c) => {
    const runId = c.req.param("runId");
    const file = c.req.param("file");
    if (file.includes("..") || file.startsWith("/")) return c.json({ error: { code: "bad-request", message: "bad file name" } }, 400);
    const full = join(xrayEvidenceRoot(), runId, file);
    if (!existsSync(full)) return c.json({ error: { code: "not-found", message: "unknown evidence file" } }, 404);
    return c.body(readFileSync(full));
  });

  return app;
}