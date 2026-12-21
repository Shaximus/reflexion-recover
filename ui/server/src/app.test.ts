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
  const cfg = loadConfig({ token: null, sessionDir: mkdtempSync(join(tmpdir(), "ui-test-")) });
  const registry = new JobRegistry(cfg.sessionDir);
  const broadcaster = new SseBroadcaster();
  const vault = new SecretVault();
  const svc = new JobService(registry, broadcaster, cfg.sessionDir);
  return { cfg, svc, deps: { jobsService: svc, broadcaster, vault } };
}

const XRAY_WF_LABELS: [string, string][] = [
  ["xray-wifi-survey", "Wi-Fi Site Survey"],
  ["xray-evil-twin-baseline", "Evil Twin Baseline"],
  ["xray-nzyme-monitor", "Nzyme Monitor"],
  ["xray-ble-scan", "BLE Advertisement Scan"],
  ["xray-ble-irk-track", "BLE IRK RPA Resolution"],
  ["xray-cellular-baseline", "Cellular Baseline (SCAT)"],
  ["xray-rayhunter-monitor", "Rayhunter LTE Monitor"],
  ["xray-middlebox-detect", "Middlebox Detection Battery"],
  ["xray-path-comparison", "A/B Path Comparison"],
  ["xray-ooni-probe", "OONI Web Connectivity Probe"],
  ["xray-correlate", "Cross-Domain Correlation"],
  ["xray-full-recon", "Full Recon"],
];
const XRAY_SYNC_ENTRIES = XRAY_WF_LABELS.map(([id]) => ({ id, mode: "sync", endpoint: "/api/xray/run" }));
const XRAY_FULL_ENTRIES = XRAY_WF_LABELS.map(([id, label]) => ({ id, label, mode: "sync", endpoint: "/api/xray/run", group: "Network X-Ray" }));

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
  it("serves manifest sync entries plus only REGISTERED job entries", async () => {
    const { cfg, svc, deps } = compose();
    // A runner registered under a manifest job id appears; "test-cap" is not
    // in the manifest, so it is never advertised.
    svc.register({
      capability: "seed-recover",
      async run(_ctx: JobContext): Promise<JobOutcome> {
        return { status: "not-found", summary: { found: false } };
      },
    });
    svc.register({
      capability: "test-cap",
      async run(_ctx: JobContext): Promise<JobOutcome> {
        return { status: "not-found", summary: { found: false } };
      },
    });
    const app = createApp(cfg, deps);
    const res = await app.request("/api/commands");
    expect(res.status).toBe(200);
    const body = (await res.json()) as {
      commands: { id: string; label: string; mode: string; endpoint: string }[];
    };
    expect(body.commands.map((cmd) => ({ id: cmd.id, mode: cmd.mode, endpoint: cmd.endpoint }))).toEqual([
      { id: "seed-recover", mode: "job", endpoint: "/api/jobs" },
      { id: "intake", mode: "sync", endpoint: "/api/intake" },
      { id: "identify", mode: "sync", endpoint: "/api/sync/identify" },
      { id: "decrypt", mode: "sync", endpoint: "/api/sync/decrypt" },
      { id: "report", mode: "sync", endpoint: "/api/sync/report" },
      { id: "solana", mode: "sync", endpoint: "/api/sync/solana" },
      { id: "path-scan", mode: "sync", endpoint: "/api/sync/path-scan" },
      { id: "agent-ops", mode: "sync", endpoint: "/api/agent-ops/slots" },
      ...XRAY_SYNC_ENTRIES,
    ]);
    expect(body.commands.every((cmd) => cmd.label.length > 0)).toBe(true);
  });

  it("advertises no job entries when no job runners are registered", async () => {
    const { cfg, deps } = compose();
    const app = createApp(cfg, deps);
    const res = await app.request("/api/commands");
    const body = (await res.json()) as { commands: { id: string; mode: string }[] };
    expect(body.commands.map((cmd) => cmd.id)).toEqual(["intake", "identify", "decrypt", "report", "solana", "path-scan", "agent-ops", ...XRAY_SYNC_ENTRIES.map((e) => e.id)]);
    expect(body.commands.every((cmd) => cmd.mode === "sync")).toBe(true);
  });

  it("serves the full manifest once every job runner is registered", async () => {
    const { cfg, svc, deps } = compose();
    for (const capability of ["seed-recover", "crack", "wipe", "passphrase-crack", "brain-crack", "key-forensics", "artifacts", "forensics"]) {
      svc.register({
        capability,
        async run(_ctx: JobContext): Promise<JobOutcome> {
          return { status: "not-found", summary: { found: false } };
        },
      });
    }
    const app = createApp(cfg, deps);
    const res = await app.request("/api/commands");
    expect(res.status).toBe(200);
    const body = (await res.json()) as {
      commands: { id: string; label: string; mode: string; endpoint: string }[];
    };
    expect(body.commands).toEqual([
      { id: "seed-recover", label: "Seed Recover", mode: "job", endpoint: "/api/jobs" },
      { id: "intake", label: "Intake", mode: "sync", endpoint: "/api/intake" },
      { id: "identify", label: "Identify", mode: "sync", endpoint: "/api/sync/identify" },
      { id: "decrypt", label: "Decrypt", mode: "sync", endpoint: "/api/sync/decrypt" },
      { id: "crack", label: "Crack", mode: "job", endpoint: "/api/jobs" },
      { id: "report", label: "Generate Report", mode: "sync", endpoint: "/api/sync/report" },
      { id: "wipe", label: "Secure Wipe", mode: "job", endpoint: "/api/jobs" },
      { id: "passphrase-crack", label: "Passphrase Crack", mode: "job", endpoint: "/api/jobs" },
      { id: "brain-crack", label: "Brain Crack", mode: "job", endpoint: "/api/jobs" },
      { id: "key-forensics", label: "Key Forensics", mode: "job", endpoint: "/api/jobs" },
      { id: "solana", label: "Solana Import", mode: "sync", endpoint: "/api/sync/solana" },
      { id: "artifacts", label: "Artifacts Scan", mode: "job", endpoint: "/api/jobs" },
      { id: "forensics", label: "Forensics Carve", mode: "job", endpoint: "/api/jobs" },
      { id: "path-scan", label: "Path Scan", mode: "sync", endpoint: "/api/sync/path-scan" },
      { id: "agent-ops", label: "Agent Ops", mode: "sync", endpoint: "/api/agent-ops/slots" },
      ...XRAY_FULL_ENTRIES,
    ]);
  });
});

describe("GET /api/jobs/:id/events", () => {
  it("SSE stream replays a terminal done frame to a late subscriber without 500", async () => {
    const { cfg, svc, deps } = compose();
    svc.register({
      capability: "echo",
      async run(_ctx: JobContext): Promise<JobOutcome> {
        return { status: "found", summary: { found: true }, secret: { name: "mnemonic", value: "alpha beta" } };
      },
    });
    const app = createApp(cfg, deps);

    // Start the echo job and let it reach its terminal state FIRST (no
    // listener subscribes during the run)...
    const startRes = await app.request("/api/jobs", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ capability: "echo", params: {} }),
    });
    expect(startRes.status).toBe(202);
    const { job } = (await startRes.json()) as { job: { jobId: string } };
    const deadline = Date.now() + 5000;
    let rec = svc.get(job.jobId);
    while (Date.now() < deadline && rec !== null && (rec.status === "queued" || rec.status === "running")) {
      await new Promise((r) => setTimeout(r, 10));
      rec = svc.get(job.jobId);
    }
    expect(rec?.status).toBe("found");

    // ...THEN connect: the replayed done frame must arrive synchronously and
    // close the stream (regression lock for the c3b1aa4 TDZ fix).
    const res = await app.request(`/api/jobs/${job.jobId}/events`);
    expect(res.status).toBe(200);
    const text = await res.text();
    expect(text).toContain("event: done");
  });
});
