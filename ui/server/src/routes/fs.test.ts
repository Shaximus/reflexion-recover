import { describe, expect, it, beforeEach } from "vitest";
import { existsSync, mkdtempSync, mkdirSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { createApp } from "../app.js";
import { loadConfig } from "../config.js";
import { JobRegistry } from "../jobs/registry.js";
import { SseBroadcaster } from "../jobs/broadcaster.js";
import { JobService } from "../jobs/runner.js";
import { SecretVault } from "../secrets/vault.js";

let root: string;

beforeEach(() => {
  root = mkdtempSync(join(tmpdir(), "ui-fsrt-"));
  mkdirSync(join(root, "sub"), { recursive: true });
  writeFileSync(join(root, "sub", "a.txt"), "hello");
});

function compose() {
  const cfg = loadConfig({
    sessionDir: mkdtempSync(join(tmpdir(), "ui-fs-sess-")),
    allowedRoots: [root],
  });
  const registry = new JobRegistry(cfg.sessionDir);
  const broadcaster = new SseBroadcaster();
  const vault = new SecretVault();
  const svc = new JobService(registry, broadcaster, cfg.sessionDir);
  return { cfg, app: createApp(cfg, { jobsService: svc, broadcaster, vault }) };
}

describe("GET /api/fs", () => {
  it("lists entries under an allowed root", async () => {
    const { app } = compose();
    const res = await app.request(`/api/fs?path=${encodeURIComponent(root)}`);
    expect(res.status).toBe(200);
    const body = (await res.json()) as { path: string; entries: { name: string; kind: string }[] };
    expect(body.path).toBe(root);
    expect(body.entries.map((e) => e.name)).toContain("sub");
  });

  it("rejects paths outside the allowed roots", async () => {
    const { app } = compose();
    const res = await app.request("/api/fs?path=/etc");
    expect(res.status).toBe(400);
    const body = (await res.json()) as { error: { code: string } };
    expect(body.error.code).toBe("outside-roots");
  });

  it("404s for a missing directory under a root", async () => {
    const { app } = compose();
    const res = await app.request(`/api/fs?path=${encodeURIComponent(join(root, "missing"))}`);
    expect(res.status).toBe(404);
  });
});

describe("POST /api/upload", () => {
  it("writes base64 payload under sessionDir/uploads", async () => {
    const { app, cfg } = compose();
    const res = await app.request("/api/upload", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ relPath: "t.txt", base64: Buffer.from("hi").toString("base64") }),
    });
    expect(res.status).toBe(200);
    const body = (await res.json()) as { path: string; bytes: number };
    expect(body.bytes).toBe(2);
    expect(existsSync(join(cfg.sessionDir, "uploads", "t.txt"))).toBe(true);
  });

  it("rejects relPath traversal", async () => {
    const { app } = compose();
    const res = await app.request("/api/upload", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ relPath: "../x", base64: Buffer.from("hi").toString("base64") }),
    });
    expect(res.status).toBe(400);
  });
});
