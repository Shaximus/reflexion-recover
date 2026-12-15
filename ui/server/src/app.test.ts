import { describe, expect, it } from "vitest";
import { mkdtempSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { createApp } from "./app.js";
import { loadConfig } from "./config.js";
import { JobRegistry } from "./jobs/registry.js";
import { SseBroadcaster } from "./jobs/broadcaster.js";
import { JobService } from "./jobs/runner.js";
import { SecretVault } from "./secrets/vault.js";
import type { JobContext, JobOutcome } from "./types.js";

function compose() {
  const cfg = loadConfig({ sessionDir: mkdtempSync(join(tmpdir(), "ui-test-")) });
  const registry = new JobRegistry(cfg.sessionDir);
  const broadcaster = new SseBroadcaster();
  const vault = new SecretVault();
  const svc = new JobService(registry, broadcaster, cfg.sessionDir);
  return { cfg, svc, deps: { jobsService: svc, broadcaster, vault } };
}

describe("GET /api/health", () => {
  it("returns ok with session dir and uptime", async () => {
    const { cfg, deps } = compose();
    const app = createApp(cfg, deps);
    const res = await app.request("/api/health");
    expect(res.status).toBe(200);
    const body = (await res.json()) as { ok: boolean; sessionDir: string; uptimeMs: number };
    expect(body.ok).toBe(true);
    expect(body.sessionDir).toBe(cfg.sessionDir);
    expect(typeof body.uptimeMs).toBe("number");
  });
});

describe("GET /api/commands", () => {
  it("lists registered job capabilities from JobService", async () => {
    const { cfg, svc, deps } = compose();
    svc.register({
      capability: "test-cap",
      async run(_ctx: JobContext): Promise<JobOutcome> {
        return { status: "not-found", summary: { found: false } };
      },
    });
    const app = createApp(cfg, deps);
    const res = await app.request("/api/commands");
    expect(res.status).toBe(200);
    const body = (await res.json()) as { commands: { id: string; label: string; mode: string }[] };
    expect(body.commands).toEqual([{ id: "test-cap", label: "test-cap", mode: "job" }]);
  });
});
