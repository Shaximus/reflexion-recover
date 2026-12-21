import { describe, expect, it, beforeEach } from "vitest";
import { existsSync, mkdtempSync, readFileSync } from "node:fs";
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
  root = mkdtempSync(join(tmpdir(), "ui-report-"));
});

function compose() {
  const cfg = loadConfig({ token: null,
    sessionDir: mkdtempSync(join(tmpdir(), "ui-report-sess-")),
    allowedRoots: [root],
  });
  const registry = new JobRegistry(cfg.sessionDir);
  const broadcaster = new SseBroadcaster();
  const vault = new SecretVault();
  const svc = new JobService(registry, broadcaster, cfg.sessionDir);
  return { cfg, app: createApp(cfg, { jobsService: svc, broadcaster, vault }) };
}

function post(app: HonoLike, path: string, body: unknown) {
  return app.request(path, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(body),
  });
}

type HonoLike = ReturnType<typeof compose>["app"];

interface ReportBody {
  ok: boolean;
  format: string;
  markdown: string;
  reportLines: string[];
  error?: string;
}

describe("POST /api/sync/report", () => {
  // ACTUAL runReport behavior on a FRESH EMPTY dir (verified by probe before
  // these tests were written): ok:true, a minimal "in_progress" report with
  // clientAlias "client" and walletType "unknown", and writeReport drops
  // recovery-report.md + recovery-report.json into the session dir. No
  // credentials are sealed (nothing was recovered), even with a protection
  // password — no recovery-credentials.enc appears.
  it("generates a minimal in_progress report for a fresh empty session dir", async () => {
    const { app } = compose();
    const sessionDir = join(root, "session");
    const res = await post(app, "/api/sync/report", { sessionDir, protectionPassword: "pw" });
    expect(res.status).toBe(200);
    const body = (await res.json()) as ReportBody;
    expect(body.ok).toBe(true);
    expect(body.format).toBe("md");
    expect(body.error).toBeUndefined();
    expect(body.markdown.startsWith("# Recovery Report — client")).toBe(true);
    expect(body.markdown).toContain("- **Wallet type:** unknown");
    expect(body.markdown).toContain("- **Status:** in_progress");
    expect(Array.isArray(body.reportLines)).toBe(true);
    expect(body.reportLines.length).toBeGreaterThan(0);
    // writeReport persisted the report (markdown is the deliverable + JSON twin).
    expect(existsSync(join(sessionDir, "recovery-report.md"))).toBe(true);
    expect(readFileSync(join(sessionDir, "recovery-report.md"), "utf8")).toBe(body.markdown);
    expect(existsSync(join(sessionDir, "recovery-report.json"))).toBe(true);
    // No recovered material => never sealed, even with a protection password.
    expect(existsSync(join(sessionDir, "recovery-credentials.enc"))).toBe(false);
  });

  it("rejects paths outside the allowed roots", async () => {
    const { app } = compose();
    const res = await post(app, "/api/sync/report", { sessionDir: "/etc" });
    expect(res.status).toBe(400);
    const body = (await res.json()) as { error: { code: string } };
    expect(body.error.code).toBe("outside-roots");
  });

  it("rejects an unsupported format with a generic invalid-params 400", async () => {
    const { app } = compose();
    const res = await post(app, "/api/sync/report", { sessionDir: join(root, "s"), format: "docx" });
    expect(res.status).toBe(400);
    const body = (await res.json()) as { error: { code: string; message: string } };
    expect(body.error.code).toBe("bad-request");
    expect(body.error.message).toBe("invalid params");
  });

  it("rejects a malformed body with a generic invalid-params 400", async () => {
    const { app } = compose();
    const res = await app.request("/api/sync/report", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: "not json",
    });
    expect(res.status).toBe(400);
    const body = (await res.json()) as { error: { message: string } };
    expect(body.error.message).toBe("invalid params");
  });
});
