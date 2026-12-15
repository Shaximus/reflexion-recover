import { describe, expect, it } from "vitest";
import { createApp } from "./app.js";
import type { UiConfig } from "./types.js";
import { mkdtempSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

function testConfig(): UiConfig {
  return {
    port: 4310,
    host: "127.0.0.1",
    sessionDir: mkdtempSync(join(tmpdir(), "ui-test-")),
    allowedRoots: [tmpdir()],
  };
}

describe("GET /api/health", () => {
  it("returns ok with session dir and uptime", async () => {
    const cfg = testConfig();
    const app = createApp(cfg, { jobs: undefined as never, vault: undefined as never, runners: undefined as never });
    const res = await app.request("/api/health");
    expect(res.status).toBe(200);
    const body = (await res.json()) as { ok: boolean; sessionDir: string; uptimeMs: number };
    expect(body.ok).toBe(true);
    expect(body.sessionDir).toBe(cfg.sessionDir);
    expect(typeof body.uptimeMs).toBe("number");
  });
});

describe("GET /api/commands", () => {
  it("lists the seed-recover job capability", async () => {
    const app = createApp(testConfig(), { jobs: undefined as never, vault: undefined as never, runners: undefined as never });
    const res = await app.request("/api/commands");
    expect(res.status).toBe(200);
    const body = (await res.json()) as { commands: { id: string; label: string; mode: string }[] };
    expect(body.commands).toEqual([{ id: "seed-recover", label: "Seed Recover", mode: "job" }]);
  });
});