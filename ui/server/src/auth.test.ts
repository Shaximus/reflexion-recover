import { describe, expect, it } from "vitest";
import { mkdtempSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { createApp } from "./app.js";
import { isLoopback, tokenMatches } from "./auth.js";
import { loadConfig } from "./config.js";
import { JobRegistry } from "./jobs/registry.js";
import { SseBroadcaster } from "./jobs/broadcaster.js";
import { JobService } from "./jobs/runner.js";
import { SecretVault } from "./secrets/vault.js";

function compose(overrides: { host?: string; token?: string } = {}) {
  // Keep the "no token" case deterministic regardless of ambient UI_TOKEN.
  delete process.env.UI_TOKEN;
  const cfg = loadConfig({ sessionDir: mkdtempSync(join(tmpdir(), "ui-auth-test-")), ...overrides });
  const registry = new JobRegistry(cfg.sessionDir);
  const broadcaster = new SseBroadcaster();
  const vault = new SecretVault();
  const svc = new JobService(registry, broadcaster, cfg.sessionDir);
  const deps = { jobsService: svc, broadcaster, vault };
  return { cfg, deps };
}

describe("tokenMatches", () => {
  it("accepts exact matches only", () => {
    expect(tokenMatches("s3cret", "s3cret")).toBe(true);
    expect(tokenMatches("s3cret", "s3cre")).toBe(false);
    expect(tokenMatches("s3cret", "s3cret2")).toBe(false);
    expect(tokenMatches("", "")).toBe(true);
  });
});

describe("isLoopback", () => {
  it("recognizes the three loopback hosts only", () => {
    expect(isLoopback("127.0.0.1")).toBe(true);
    expect(isLoopback("localhost")).toBe(true);
    expect(isLoopback("::1")).toBe(true);
    expect(isLoopback("0.0.0.0")).toBe(false);
  });
});

describe("auth middleware — non-loopback with token (0.0.0.0 + s3cret)", () => {
  it("rejects /api/jobs without a token", async () => {
    const { cfg, deps } = compose({ host: "0.0.0.0", token: "s3cret" });
    const app = createApp(cfg, deps);
    const res = await app.request("/api/jobs");
    expect(res.status).toBe(401);
    const body = (await res.json()) as { error: { code: string } };
    expect(body.error.code).toBe("unauthorized");
  });

  it("accepts the Bearer header", async () => {
    const { cfg, deps } = compose({ host: "0.0.0.0", token: "s3cret" });
    const app = createApp(cfg, deps);
    const res = await app.request("/api/jobs", { headers: { Authorization: "Bearer s3cret" } });
    expect(res.status).toBe(200);
  });

  it("accepts the ?token= query form", async () => {
    const { cfg, deps } = compose({ host: "0.0.0.0", token: "s3cret" });
    const app = createApp(cfg, deps);
    const res = await app.request("/api/jobs?token=s3cret");
    expect(res.status).toBe(200);
  });

  it("rejects a wrong token (both forms)", async () => {
    const { cfg, deps } = compose({ host: "0.0.0.0", token: "s3cret" });
    const app = createApp(cfg, deps);
    const res = await app.request("/api/jobs", { headers: { Authorization: "Bearer wrong" } });
    expect(res.status).toBe(401);
    const bad = await app.request("/api/jobs?token=wrong");
    expect(bad.status).toBe(401);
  });

  it("leaves /api/health ungated", async () => {
    const { cfg, deps } = compose({ host: "0.0.0.0", token: "s3cret" });
    const app = createApp(cfg, deps);
    const res = await app.request("/api/health");
    expect(res.status).toBe(200);
  });

  it("never 401s non-/api paths (static SPA shell stays loadable for TokenGate)", async () => {
    const { cfg, deps } = compose({ host: "0.0.0.0", token: "s3cret" });
    const app = createApp(cfg, deps);
    // Whether the built bundle exists at cfg.clientDir varies per checkout;
    // the invariant is the middleware must not gate these (401 = gated).
    for (const path of ["/", "/assets/app.js", "/anything"]) {
      const res = await app.request(path);
      expect(res.status, path).not.toBe(401);
    }
  });
});

describe("auth middleware — ungated configurations", () => {
  it("loopback host with a token stays ungated", async () => {
    const { cfg, deps } = compose({ host: "127.0.0.1", token: "s3cret" });
    const app = createApp(cfg, deps);
    const res = await app.request("/api/jobs");
    expect(res.status).toBe(200);
  });

  it("non-loopback host without a token stays ungated", async () => {
    const { cfg, deps } = compose({ host: "0.0.0.0" });
    const app = createApp(cfg, deps);
    const res = await app.request("/api/jobs");
    expect(res.status).toBe(200);
  });
});
