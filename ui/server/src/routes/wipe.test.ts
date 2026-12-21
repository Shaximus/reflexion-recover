import { describe, expect, it, beforeEach } from "vitest";
import { existsSync, mkdirSync, mkdtempSync, readFileSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { createApp } from "../app.js";
import { loadConfig } from "../config.js";
import { JobRegistry } from "../jobs/registry.js";
import { SseBroadcaster } from "../jobs/broadcaster.js";
import { JobService } from "../jobs/runner.js";
import { SecretVault } from "../secrets/vault.js";
import { wipeRunner } from "../adapters/wipe.js";

let root: string;

beforeEach(() => {
  root = mkdtempSync(join(tmpdir(), "ui-wipe-"));
});

function compose(allowedRoots: string[]) {
  const cfg = loadConfig({ token: null,
    sessionDir: mkdtempSync(join(tmpdir(), "ui-wipe-sess-")),
    allowedRoots,
  });
  const registry = new JobRegistry(cfg.sessionDir);
  const broadcaster = new SseBroadcaster();
  const vault = new SecretVault();
  const svc = new JobService(registry, broadcaster, cfg.sessionDir, undefined, cfg.allowedRoots);
  svc.register(wipeRunner);
  return { cfg, svc, app: createApp(cfg, { jobsService: svc, broadcaster, vault }) };
}

function post(app: HonoLike, path: string, body: unknown) {
  return app.request(path, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(body),
  });
}

type HonoLike = ReturnType<typeof compose>["app"];

async function pollTerminal(svc: JobService, jobId: string): Promise<string> {
  for (let i = 0; i < 600; i++) {
    const rec = svc.get(jobId);
    if (rec !== null && ["found", "not-found", "failed", "cancelled"].includes(rec.status)) return rec.status;
    await new Promise((r) => setTimeout(r, 50));
  }
  return "timeout";
}

/** A session dir holding two dummy files; returns the dir + their byte total. */
function stageSessionDir(name = "session"): { dir: string; totalBytes: number } {
  const dir = join(root, name);
  mkdirSync(dir);
  writeFileSync(join(dir, "a.txt"), "dummy-a"); // 7 bytes
  writeFileSync(join(dir, "b.txt"), "dummy-b"); // 7 bytes
  return { dir, totalBytes: 14 };
}

describe("POST /api/sync/wipe-preview", () => {
  it("lists the dummy files as a dry-run manifest without touching them", async () => {
    const { app } = compose([root]);
    const { dir, totalBytes } = stageSessionDir();
    const res = await post(app, "/api/sync/wipe-preview", { sessionDir: dir });
    expect(res.status).toBe(200);
    const body = (await res.json()) as {
      result: {
        ok: boolean;
        dryRun: boolean;
        manifest: { files: { relativePath: string; status: string }[]; totalBytes: number; error?: string };
      };
    };
    expect(body.result.ok).toBe(true);
    expect(body.result.dryRun).toBe(true);
    expect(body.result.manifest.error).toBeUndefined();
    expect(body.result.manifest.files.map((f) => f.relativePath).sort()).toEqual(["a.txt", "b.txt"]);
    expect(body.result.manifest.files.every((f) => f.status === "dry-run")).toBe(true);
    expect(body.result.manifest.totalBytes).toBe(totalBytes);
    // Nothing was overwritten or deleted.
    expect(existsSync(dir)).toBe(true);
    expect(readFileSync(join(dir, "a.txt"), "utf8")).toBe("dummy-a");
    expect(readFileSync(join(dir, "b.txt"), "utf8")).toBe("dummy-b");
  });

  it("rejects paths outside the allowed roots", async () => {
    const { app } = compose([root]);
    const res = await post(app, "/api/sync/wipe-preview", { sessionDir: "/etc" });
    expect(res.status).toBe(400);
    const body = (await res.json()) as { error: { code: string } };
    expect(body.error.code).toBe("outside-roots");
  });
});

describe("wipe runner (job)", () => {
  it("shreds the dummy files end-to-end with a found-as-success summary", async () => {
    const { app, svc, cfg } = compose([root]);
    const { dir } = stageSessionDir();
    const start = await post(app, "/api/jobs", { capability: "wipe", params: { sessionDir: dir } });
    expect(start.status).toBe(202);
    const { job } = (await start.json()) as { job: { jobId: string } };
    expect(await pollTerminal(svc, job.jobId)).toBe("found");
    const rec = svc.get(job.jobId);
    expect(rec?.result).toMatchObject({ found: true });
    expect(rec?.result?.note).toMatch(/^wiped 2 files \(14 bytes\)$/);
    expect(rec?.secretAvailable).toBe(false);
    // The session dir and its files are GONE (overwrite-before-unlink, then removed).
    expect(existsSync(dir)).toBe(false);
    // Registry disk carries only paths/counts — never file contents.
    const disk = readFileSync(join(cfg.sessionDir, "ui", "jobs", `${job.jobId}.json`), "utf8");
    expect(disk).not.toContain("dummy-a");
    expect(disk).not.toContain("dummy-b");
    expect(disk).toContain("wiped 2 files (14 bytes)");
  }, 30000);

  it("survives a self-wipe of the server's own session dir — the registry recreates itself", async () => {
    // The registry record lives INSIDE the wiped dir (<sessionDir>/ui/jobs/),
    // so the wipe shreds its own mid-run record: the pipeline must recreate
    // the record and still persist the terminal state + wipe note.
    const sessionDir = mkdtempSync(join(tmpdir(), "ui-wipe-self-"));
    writeFileSync(join(sessionDir, "a.txt"), "dummy-a");
    writeFileSync(join(sessionDir, "b.txt"), "dummy-b");
    const cfg = loadConfig({ token: null, sessionDir, allowedRoots: [] });
    const registry = new JobRegistry(cfg.sessionDir);
    const broadcaster = new SseBroadcaster();
    const vault = new SecretVault();
    const svc = new JobService(registry, broadcaster, cfg.sessionDir, undefined, cfg.allowedRoots);
    svc.register(wipeRunner);
    const app = createApp(cfg, { jobsService: svc, broadcaster, vault });

    const start = await post(app, "/api/jobs", { capability: "wipe", params: { sessionDir } });
    expect(start.status).toBe(202);
    const { job } = (await start.json()) as { job: { jobId: string } };
    expect(await pollTerminal(svc, job.jobId)).toBe("found");

    // The terminal record — with the wipe note — was RECREATED after the shred.
    const rec = svc.get(job.jobId);
    expect(rec?.status).toBe("found");
    expect(rec?.result?.note).toMatch(/^wiped \d+ files \(\d+ bytes\)$/);
    expect(readFileSync(join(sessionDir, "ui", "jobs", `${job.jobId}.json`), "utf8")).toContain("wiped");

    // A post-wipe list (GET /api/jobs) no longer 500s (readdirSync ENOENT).
    const listRes = await app.request("/api/jobs");
    expect(listRes.status).toBe(200);
    const listBody = (await listRes.json()) as { jobs: { jobId: string }[] };
    expect(listBody.jobs.map((j) => j.jobId)).toContain(job.jobId);

    // A fresh registry write recreates the shredded dir (POST /api/jobs path).
    registry.create("probe-job", "probe", {});
    expect(registry.get("probe-job")?.jobId).toBe("probe-job");
  }, 30000);

  it("refuses sessionDir=\"/\" with a clean failed outcome (empty allowedRoots)", async () => {
    const { app, svc } = compose([]);
    const start = await post(app, "/api/jobs", { capability: "wipe", params: { sessionDir: "/" } });
    expect(start.status).toBe(202);
    const { job } = (await start.json()) as { job: { jobId: string } };
    expect(await pollTerminal(svc, job.jobId)).toBe("failed");
    expect(svc.get(job.jobId)?.error).toContain("refusing to wipe filesystem root");
  });

  it("fails on a sessionDir outside the allowed roots before the root guard", async () => {
    const { app, svc } = compose([root]);
    const start = await post(app, "/api/jobs", { capability: "wipe", params: { sessionDir: "/" } });
    expect(start.status).toBe(202);
    const { job } = (await start.json()) as { job: { jobId: string } };
    expect(await pollTerminal(svc, job.jobId)).toBe("failed");
    expect(svc.get(job.jobId)?.error).toContain("path not under allowed roots");
  });

  it("rejects invalid params with a clean failed outcome", async () => {
    const { app, svc } = compose([root]);
    const start = await post(app, "/api/jobs", { capability: "wipe", params: { passes: "many" } });
    expect(start.status).toBe(202);
    const { job } = (await start.json()) as { job: { jobId: string } };
    expect(await pollTerminal(svc, job.jobId)).toBe("failed");
    expect(svc.get(job.jobId)?.error).toContain("invalid params");
  });
});
