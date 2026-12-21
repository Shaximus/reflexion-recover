import { describe, expect, it } from "vitest";
import { copyFileSync, mkdtempSync, readFileSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { createApp } from "../app.js";
import { loadConfig } from "../config.js";
import { JobRegistry } from "../jobs/registry.js";
import { SseBroadcaster } from "../jobs/broadcaster.js";
import { JobService } from "../jobs/runner.js";
import { SecretVault } from "../secrets/vault.js";
import { crackRunner } from "../adapters/crack.js";
import { makeProfile } from "../../../../tests/unit/profile-factory.js";

// Provenance: tests/unit/crack-engine.test.ts — the same synthetic Keplr
// fixture (tests/fixtures/keplr) and the same direct-guess profile trick:
// the fixture's test_password goes in direct_guesses so it is candidate #1.
const here = fileURLToPath(import.meta.url);
const FIXTURE_VAULT = join(here, "..", "..", "..", "..", "..", "tests", "fixtures", "keplr", "test-vault.json");
const FIXTURE_ANSWERS = join(here, "..", "..", "..", "..", "..", "tests", "fixtures", "keplr", "test-answers.json");

function compose() {
  const cfg = loadConfig({ token: null, sessionDir: mkdtempSync(join(tmpdir(), "ui-crack-")) });
  const registry = new JobRegistry(cfg.sessionDir);
  const broadcaster = new SseBroadcaster();
  const vault = new SecretVault();
  const svc = new JobService(registry, broadcaster, cfg.sessionDir, (id, s) => vault.set(id, s.name, s.value));
  svc.register(crackRunner);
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

interface FixtureBundle {
  walletFile: string;
  profileFile: string;
  testPassword: string;
}

function stageFixtureFiles(): FixtureBundle {
  const dir = mkdtempSync(join(tmpdir(), "ui-crack-fx-"));
  const answers = JSON.parse(readFileSync(FIXTURE_ANSWERS, "utf8")) as { test_password: string };
  const walletFile = join(dir, "test-vault.json");
  copyFileSync(FIXTURE_VAULT, walletFile);
  const profileFile = join(dir, "profile.json");
  writeFileSync(profileFile, JSON.stringify(makeProfile({ direct_guesses: [answers.test_password] }), null, 2));
  return { walletFile, profileFile, testPassword: answers.test_password };
}

describe("crack adapter (job)", () => {
  it("cracks the fixture vault and reveals the password from the vault", async () => {
    const { app, svc, vault } = compose();
    const fx = stageFixtureFiles();
    const res = await app.request("/api/jobs", {
      method: "POST", headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ capability: "crack", params: { walletFile: fx.walletFile, profileFile: fx.profileFile } }),
    });
    expect(res.status).toBe(202);
    const { job } = (await res.json()) as { job: { jobId: string } };
    expect(await pollTerminal(svc, job.jobId)).toBe("found");
    const rec = svc.get(job.jobId);
    expect(rec?.result).toMatchObject({ found: true, passwordRecovered: true, walletType: "keplr" });
    const secrets = (await (await app.request(`/api/jobs/${job.jobId}/secrets`)).json()) as {
      secrets: { name: string; value: string }[];
    };
    expect(secrets).toEqual({ secrets: [{ name: "password", value: fx.testPassword }] });
    expect(vault.get(job.jobId, "password")).toBe(fx.testPassword);
  }, 30000);

  it("never writes the password to the registry file on disk", async () => {
    const { app, svc, cfg } = compose();
    const fx = stageFixtureFiles();
    const res = await app.request("/api/jobs", {
      method: "POST", headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ capability: "crack", params: { walletFile: fx.walletFile, profileFile: fx.profileFile } }),
    });
    const { job } = (await res.json()) as { job: { jobId: string } };
    await pollTerminal(svc, job.jobId);
    const disk = readFileSync(join(cfg.sessionDir, "ui", "jobs", `${job.jobId}.json`), "utf8");
    // Params carry only wallet/profile PATHS — no secrets. The password itself
    // lives in the vault only.
    expect(disk).not.toContain(fx.testPassword);
    expect(disk.toLowerCase()).not.toContain("keplr_t3st");
  }, 30000);

  it("fails fast with a clean error on an unrecognized wallet", async () => {
    const { app, svc, cfg } = compose();
    const walletFile = join(cfg.sessionDir, "junk.json");
    writeFileSync(walletFile, JSON.stringify({ hello: "world" }));
    const res = await app.request("/api/jobs", {
      method: "POST", headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ capability: "crack", params: { walletFile, profileFile: walletFile } }),
    });
    const { job } = (await res.json()) as { job: { jobId: string } };
    expect(await pollTerminal(svc, job.jobId)).toBe("failed");
    expect(svc.get(job.jobId)?.error).toContain("unrecognized wallet");
  });

  it("fails with a roots error before detection when params lie outside the allowed roots", async () => {
    const cfg = loadConfig({ token: null,
      sessionDir: mkdtempSync(join(tmpdir(), "ui-crack-")),
      allowedRoots: [mkdtempSync(join(tmpdir(), "ui-crack-root-"))],
    });
    const registry = new JobRegistry(cfg.sessionDir);
    const broadcaster = new SseBroadcaster();
    const vault = new SecretVault();
    const svc = new JobService(registry, broadcaster, cfg.sessionDir, undefined, cfg.allowedRoots);
    svc.register(crackRunner);
    const app = createApp(cfg, { jobsService: svc, broadcaster, vault });
    // Deliberately outside cfg.allowedRoots: a valid-looking Keplr vault in a
    // third tmpdir. Resolution must reject it BEFORE detectWallet runs, so the
    // error names the roots — never "unrecognized wallet".
    const outside = join(mkdtempSync(join(tmpdir(), "ui-crack-outside-")), "test-vault.json");
    copyFileSync(FIXTURE_VAULT, outside);
    const res = await app.request("/api/jobs", {
      method: "POST", headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ capability: "crack", params: { walletFile: outside, profileFile: outside } }),
    });
    expect(res.status).toBe(202);
    const { job } = (await res.json()) as { job: { jobId: string } };
    expect(await pollTerminal(svc, job.jobId)).toBe("failed");
    const rec = svc.get(job.jobId);
    expect(rec?.error).toContain("path not under allowed roots");
    expect(rec?.error).not.toContain("unrecognized wallet");
  });

  it("rejects invalid params with a clean failed outcome", async () => {
    const { app, svc } = compose();
    const res = await app.request("/api/jobs", {
      method: "POST", headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ capability: "crack", params: { profileFile: "x.json" } }),
    });
    const { job } = (await res.json()) as { job: { jobId: string } };
    expect(await pollTerminal(svc, job.jobId)).toBe("failed");
    expect(svc.get(job.jobId)?.error).toContain("invalid params");
  });
});
