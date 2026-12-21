import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { mkdtempSync } from "node:fs";
import { request as httpRequest, type Server } from "node:http";
import type { AddressInfo } from "node:net";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { serve } from "@hono/node-server";
import { createApp } from "./app.js";
import { loadConfig } from "./config.js";
import { JobRegistry } from "./jobs/registry.js";
import { SseBroadcaster } from "./jobs/broadcaster.js";
import { JobService } from "./jobs/runner.js";
import { SecretVault } from "./secrets/vault.js";

/** The guards over a real socket: header behaviour that app.request() cannot reproduce. */
describe("HTTP behaviour on the wire", () => {
  let server: Server;
  let base = "";
  let port = 0;
  const token = "wire-token-0123456789"; // gitleaks:allow (synthetic test value)

  beforeAll(async () => {
    const cfg = loadConfig({ sessionDir: mkdtempSync(join(tmpdir(), "ui-wire-")), token });
    const registry = new JobRegistry(cfg.sessionDir);
    const broadcaster = new SseBroadcaster();
    const svc = new JobService(registry, broadcaster, cfg.sessionDir);
    const app = createApp(cfg, { jobsService: svc, broadcaster, vault: new SecretVault() });
    server = serve({ fetch: app.fetch, port: 0, hostname: "127.0.0.1" }) as unknown as Server;
    await new Promise<void>((r) => (server.listening ? r() : server.once("listening", () => r())));
    port = (server.address() as AddressInfo).port;
    base = `http://127.0.0.1:${port}`;
    // The config's own port is what Host/Origin are compared with.
    cfg.port = port;
  });
  afterAll(() => { server.close(); });

  const auth = { Authorization: `Bearer ${token}` };

  it("refuses a text/plain body (the CORS-free CSRF vector) with 415", async () => {
    const res = await fetch(`${base}/api/jobs`, { method: "POST", headers: { ...auth, "Content-Type": "text/plain" }, body: "{}" });
    expect(res.status).toBe(415);
  });

  it("refuses a body with no declared type with 415", async () => {
    const res = await fetch(`${base}/api/jobs`, { method: "POST", headers: auth, body: new Blob(["{}"]) });
    expect(res.status).toBe(415);
  });

  it("still accepts a JSON body", async () => {
    const res = await fetch(`${base}/api/jobs`, { method: "POST", headers: { ...auth, "Content-Type": "application/json" }, body: "{}" });
    expect([401, 403, 415]).not.toContain(res.status);
  });

  it("still accepts a body-less POST such as the UI's resume button", async () => {
    const res = await fetch(`${base}/api/jobs`, { method: "POST", headers: auth });
    expect([401, 403, 415]).not.toContain(res.status);
  });

  it("refuses a cross-origin browser POST even with a valid token (403)", async () => {
    const res = await fetch(`${base}/api/jobs`, { method: "POST", headers: { ...auth, "Content-Type": "application/json", Origin: "https://evil.example" }, body: "{}" });
    expect(res.status).toBe(403);
  });

  it("refuses a foreign Host header (403), the DNS-rebinding shape", async () => {
    const status = await new Promise<number>((resolve, reject) => {
      const req = httpRequest({ host: "127.0.0.1", port, path: "/api/health", headers: { Host: "evil.example" } }, (res) => { res.resume(); resolve(res.statusCode ?? 0); });
      req.on("error", reject);
      req.end();
    });
    expect(status).toBe(403);
  });

  it("serves the health endpoint without a token", async () => {
    expect((await fetch(`${base}/api/health`)).status).toBe(200);
  });
});
