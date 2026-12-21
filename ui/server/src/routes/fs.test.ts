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
  const cfg = loadConfig({ token: null,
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

describe("GET /api/fs/file", () => {
  it("round-trips a small file under an allowed root with no-store", async () => {
    const { app } = compose();
    const res = await app.request(`/api/fs/file?path=${encodeURIComponent(join(root, "sub", "a.txt"))}`);
    expect(res.status).toBe(200);
    expect(res.headers.get("Cache-Control")).toBe("no-store");
    const body = (await res.json()) as { path: string; content: string; sizeBytes: number; truncated: boolean };
    expect(body.path).toBe(join(root, "sub", "a.txt"));
    expect(body.content).toBe("hello");
    expect(body.sizeBytes).toBe(5);
    expect(body.truncated).toBe(false);
  });

  it("rejects paths outside the allowed roots", async () => {
    const { app } = compose();
    const res = await app.request("/api/fs/file?path=/etc/hosts");
    expect(res.status).toBe(400);
    const body = (await res.json()) as { error: { code: string } };
    expect(body.error.code).toBe("outside-roots");
  });

  it("truncates files larger than 1 MB and reports the full size", async () => {
    const { app } = compose();
    // 1.1 MB of ASCII so byte length === string length (no multibyte drift).
    writeFileSync(join(root, "sub", "big.txt"), "a".repeat(1_100_000));
    const res = await app.request(`/api/fs/file?path=${encodeURIComponent(join(root, "sub", "big.txt"))}`);
    expect(res.status).toBe(200);
    const body = (await res.json()) as { content: string; sizeBytes: number; truncated: boolean };
    expect(body.sizeBytes).toBe(1_100_000);
    expect(body.truncated).toBe(true);
    expect(body.content.length).toBe(1024 * 1024);
  });

  it("backs the decode boundary off a multi-byte character cut by the cap", async () => {
    const { app } = compose();
    // The 1 MB cap lands on the LEAD byte of "é" (0xc3 0xa9): the partial
    // character is dropped so the content ends clean — no U+FFFD.
    writeFileSync(join(root, "sub", "straddle.txt"), "a".repeat(1024 * 1024 - 1) + "é" + "tail");
    const res = await app.request(`/api/fs/file?path=${encodeURIComponent(join(root, "sub", "straddle.txt"))}`);
    expect(res.status).toBe(200);
    const body = (await res.json()) as { content: string; truncated: boolean };
    expect(body.truncated).toBe(true);
    expect(body.content).toBe("a".repeat(1024 * 1024 - 1));
    expect(body.content).not.toContain("\uFFFD");
  });

  it("keeps a multi-byte character that completes exactly at the cap", async () => {
    const { app } = compose();
    // "é" occupies bytes MAX-2..MAX-1, completing exactly at the cap: the
    // full character survives (no over-eager backing off).
    writeFileSync(join(root, "sub", "exact-boundary.txt"), "a".repeat(1024 * 1024 - 2) + "é" + "tail");
    const res = await app.request(`/api/fs/file?path=${encodeURIComponent(join(root, "sub", "exact-boundary.txt"))}`);
    expect(res.status).toBe(200);
    const body = (await res.json()) as { content: string; truncated: boolean };
    expect(body.truncated).toBe(true);
    expect(body.content).toBe("a".repeat(1024 * 1024 - 2) + "é");
  });

  it("404s for a missing file under a root", async () => {
    const { app } = compose();
    const res = await app.request(`/api/fs/file?path=${encodeURIComponent(join(root, "missing.txt"))}`);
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
