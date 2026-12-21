import { describe, expect, it } from "vitest";
import { mkdtempSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { createApp } from "../app.js";
import { loadConfig } from "../config.js";
import { JobRegistry } from "../jobs/registry.js";
import { SseBroadcaster } from "../jobs/broadcaster.js";
import { JobService } from "../jobs/runner.js";
import { SecretVault } from "../secrets/vault.js";
import { seedRecoverRunner } from "./seed-recover.js";

// Provenance: tests/unit/seed-recover.test.ts — oracle mnemonic + its pinned
// cosmos address (Slip10 + bech32 via the repo's own derive.ts pipeline).
const ORACLE = "fortune balcony kiss bottom dream obey repair legal actress hurdle offer dry";
const ORACLE_COSMOS = "cosmos1nptjyl3hlhnkm786cm98q5rcgje9c7xmjmd456";

function compose() {
  const cfg = loadConfig({ token: null, sessionDir: mkdtempSync(join(tmpdir(), "ui-adapt-")) });
  const registry = new JobRegistry(cfg.sessionDir);
  const broadcaster = new SseBroadcaster();
  const vault = new SecretVault();
  const svc = new JobService(registry, broadcaster, cfg.sessionDir, (id, s) => vault.set(id, s.name, s.value));
  svc.register(seedRecoverRunner);
  return { app: createApp(cfg, { jobsService: svc, broadcaster, vault }), cfg, registry, svc, vault };
}

async function pollTerminal(svc: JobService, jobId: string): Promise<string> {
  for (let i = 0; i < 600; i++) {
    const rec = svc.get(jobId);
    if (rec !== null && ["found", "not-found", "failed", "cancelled"].includes(rec.status)) return rec.status;
    await new Promise((r) => setTimeout(r, 50));
  }
  return "timeout";
}

describe("seed-recover adapter", () => {
  it("recovers the oracle mnemonic with one unknown word", async () => {
    const { app, svc, vault } = compose();
    const phrase = ORACLE.split(" ").map((w, i) => (i === 1 ? "?" : w)).join(" ");
    const res = await app.request("/api/jobs", {
      method: "POST", headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ capability: "seed-recover", params: { phrase, knownAddress: ORACLE_COSMOS, coin: "cosmos" } }),
    });
    expect(res.status).toBe(202);
    const { job } = (await res.json()) as { job: { jobId: string } };
    expect(await pollTerminal(svc, job.jobId)).toBe("found");
    const secrets = await (await app.request(`/api/jobs/${job.jobId}/secrets`)).json();
    expect(secrets).toEqual({ secrets: [{ name: "mnemonic", value: ORACLE.split(" ").map((w, i) => (i === 1 ? "balcony" : w)).join(" ") }] });
    expect(vault.get(job.jobId, "mnemonic")).toContain("balcony");
  });

  it("rejects invalid params with a clean failed outcome", async () => {
    const { app, svc } = compose();
    const res = await app.request("/api/jobs", {
      method: "POST", headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ capability: "seed-recover", params: { phrase: "not a mnemonic", coin: "dog" } }),
    });
    const { job } = (await res.json()) as { job: { jobId: string } };
    expect(await pollTerminal(svc, job.jobId)).toBe("failed");
    expect(svc.get(job.jobId)?.error).toContain("invalid params");
  });

  it("never writes the phrase words to the registry file", async () => {
    const { app, svc, cfg } = compose();
    const phrase = ORACLE.split(" ").map((w, i) => (i === 1 ? "?" : w)).join(" ");
    const res = await app.request("/api/jobs", {
      method: "POST", headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ capability: "seed-recover", params: { phrase, knownAddress: ORACLE_COSMOS, coin: "cosmos" } }),
    });
    const { job } = (await res.json()) as { job: { jobId: string } };
    await pollTerminal(svc, job.jobId);
    const { readFileSync } = await import("node:fs");
    const disk = readFileSync(join(cfg.sessionDir, "ui", "jobs", `${job.jobId}.json`), "utf8");
    expect(disk).not.toContain("fortune");
    expect(disk).not.toContain("balcony");
  });
});
