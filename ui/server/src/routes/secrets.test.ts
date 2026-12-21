import { describe, expect, it } from "vitest";
import { mkdtempSync, readFileSync, readdirSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { createApp } from "../app.js";
import { loadConfig } from "../config.js";
import { JobRegistry } from "../jobs/registry.js";
import { SseBroadcaster } from "../jobs/broadcaster.js";
import { JobService } from "../jobs/runner.js";
import { SecretVault } from "../secrets/vault.js";
import type { JobContext, JobOutcome } from "../types.js";

function echoRunner(secret?: { name: string; value: string }) {
  return {
    capability: "echo",
    async run(_ctx: JobContext): Promise<JobOutcome> {
      return { status: "found" as const, summary: { found: true }, ...(secret !== undefined ? { secret } : {}) };
    },
  };
}

function compose(secret?: { name: string; value: string }) {
  const cfg = loadConfig({ token: null, sessionDir: mkdtempSync(join(tmpdir(), "ui-sec-")) });
  const registry = new JobRegistry(cfg.sessionDir);
  const broadcaster = new SseBroadcaster();
  const vault = new SecretVault();
  const svc = new JobService(registry, broadcaster, cfg.sessionDir, (id, s) => vault.set(id, s.name, s.value));
  svc.register(echoRunner(secret));
  const app = createApp(cfg, { jobsService: svc, broadcaster, vault });
  return { app, cfg, registry, svc };
}

async function runToTerminal(svc: JobService, jobId: string): Promise<void> {
  for (let i = 0; i < 200; i++) {
    const rec = svc.get(jobId);
    if (rec !== null && ["found", "not-found", "failed", "cancelled"].includes(rec.status)) return;
    await new Promise((r) => setTimeout(r, 10));
  }
  throw new Error("job never reached terminal state");
}

describe("reveal endpoint", () => {
  it("returns the stored secret with no-store and keeps it off disk", async () => {
    const { app, cfg, svc } = compose({ name: "password", value: "hunter2" });
    const start = await app.request("/api/jobs", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ capability: "echo", params: { passphrase: "input-pw" } }),
    });
    expect(start.status).toBe(202);
    const { job } = (await start.json()) as { job: { jobId: string } };
    await runToTerminal(svc, job.jobId);
    const res = await app.request(`/api/jobs/${job.jobId}/secrets`);
    expect(res.status).toBe(200);
    expect(res.headers.get("Cache-Control")).toBe("no-store");
    expect(await res.json()).toEqual({ secrets: [{ name: "password", value: "hunter2" }] });
    const disk = readFileSync(join(cfg.sessionDir, "ui", "jobs", `${job.jobId}.json`), "utf8");
    expect(disk).not.toContain("hunter2");
    expect(disk).not.toContain("input-pw");
    expect(readdirSync(join(cfg.sessionDir, "ui", "jobs")).filter((f) => f.endsWith(".tmp"))).toHaveLength(0);
  });

  it("410s when the job produced no secret", async () => {
    const { app, svc } = compose(undefined);
    const start = await app.request("/api/jobs", {
      method: "POST", headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ capability: "echo", params: {} }),
    });
    const { job } = (await start.json()) as { job: { jobId: string } };
    await runToTerminal(svc, job.jobId);
    const res = await app.request(`/api/jobs/${job.jobId}/secrets`);
    expect(res.status).toBe(410);
  });

  it("404s for unknown jobs", async () => {
    const { app } = compose(undefined);
    const res = await app.request("/api/jobs/nope/secrets");
    expect(res.status).toBe(404);
  });
});
