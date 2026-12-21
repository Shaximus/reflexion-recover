import { describe, it, expect, beforeEach } from "vitest";
import { mkdirSync, mkdtempSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { JobRegistry } from "../jobs/registry.js";
import { SseBroadcaster } from "../jobs/broadcaster.js";
import { JobService } from "../jobs/runner.js";
import { buildXrayRunner } from "../adapters/xray.js";
import { xrayRoutes } from "./xray.js";

describe("xray routes", () => {
  let svc: JobService;
  let app: ReturnType<typeof xrayRoutes>;
  let evidence: string;
  beforeEach(() => {
    const session = mkdtempSync(join(tmpdir(), "xray-svc-"));
    evidence = mkdtempSync(join(tmpdir(), "xray-ev-"));
    process.env.XRAY_EVIDENCE_ROOT = evidence;
    const broadcaster = new SseBroadcaster();
    svc = new JobService(new JobRegistry(session), broadcaster, session);
    svc.register(buildXrayRunner(broadcaster));
    app = xrayRoutes(svc);
  });

  it("lists all 12 workflows with tool status", async () => {
    const res = await app.request("/api/xray/workflows");
    expect(res.status).toBe(200);
    const body = await res.json() as { workflows: { id: string; missingRequired: string[] }[] };
    expect(body.workflows).toHaveLength(12);
    const wifi = body.workflows.find((w) => w.id === "wifi-survey");
    expect(wifi?.missingRequired).toContain("kismet");
  });

  it("returns detail for a known workflow and 404 for unknown", async () => {
    const ok = await app.request("/api/xray/workflows/wifi-survey");
    expect(ok.status).toBe(200);
    const detail = await ok.json() as { workflow: { id: string }; tools: { bin: string; found: boolean }[]; missingRequired: string[] };
    expect(detail.workflow.id).toBe("wifi-survey");
    // kismet is absent on this host; btmon (bluez) is present — check the absent one.
    expect(detail.tools.some((t) => t.bin === "kismet" && !t.found)).toBe(true);
    expect(detail.missingRequired).toContain("kismet");
    const missing = await app.request("/api/xray/workflows/nope");
    expect(missing.status).toBe(404);
  });

  it("dispatches a run into the job service", async () => {
    const res = await app.request("/api/xray/run", {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ workflow: "ble-irk-track", params: { irk: "00112233445566778899aabbccddeeff", "pcap-file": "/tmp/x.txt" } }),
    });
    expect(res.status).toBe(202);
    const body = await res.json() as { job: { jobId: string; capability: string; status: string } };
    expect(body.job.capability).toBe("xray");
    expect(["queued", "running"]).toContain(body.job.status);
    expect(svc.get(body.job.jobId)?.capability).toBe("xray");
  });

  it("rejects a hostile parameter with 400 before any job exists (validation at the HTTP boundary)", async () => {
    const before = svc.list().length;
    const res = await app.request("/api/xray/run", {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ workflow: "wifi-survey", params: { interface: "wlan0; touch /tmp/pwned" } }),
    });
    expect(res.status).toBe(400);
    const body = (await res.json()) as { error: { code: string; message: string } };
    expect(body.error.code).toBe("bad-request");
    expect(body.error.message).toMatch(/interface/);
    expect(svc.list().length).toBe(before);
  });

  it("rejects a missing required parameter with 400", async () => {
    const res = await app.request("/api/xray/run", {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ workflow: "wifi-survey", params: {} }),
    });
    expect(res.status).toBe(400);
    expect(((await res.json()) as { error: { message: string } }).error.message).toMatch(/missing required param: interface/);
  });

  it("404s unknown workflow on run and bad-request on bad body", async () => {
    const unknown = await app.request("/api/xray/run", {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ workflow: "nope", params: {} }),
    });
    expect(unknown.status).toBe(404);
    const bad = await app.request("/api/xray/run", {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ params: {} }),
    });
    expect(bad.status).toBe(400);
  });

  it("serves evidence files and blocks path traversal", async () => {
    const runDir = join(evidence, "run-x");
    mkdirSync(runDir, { recursive: true });
    writeFileSync(join(runDir, "MANIFEST.sha256"), "abc  artifact.txt\n");
    const list = await app.request("/api/xray/evidence/run-x");
    expect(list.status).toBe(200);
    const body = await list.json() as { files: { name: string }[] };
    expect(body.files.map((f) => f.name)).toContain("MANIFEST.sha256");
    const file = await app.request("/api/xray/evidence/run-x/MANIFEST.sha256");
    expect(await file.text()).toContain("abc");
    const traversal = await app.request("/api/xray/evidence/run-x/..%2Fsecrets");
    expect(traversal.status).toBe(400);
    const missing = await app.request("/api/xray/evidence/run-z");
    expect(missing.status).toBe(404);
  });
});