import { describe, expect, it, beforeEach, vi } from "vitest";
import { mkdtempSync, readFileSync, readdirSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { JobRegistry } from "./registry.js";
import { SseBroadcaster } from "./broadcaster.js";
import { JobService } from "./runner.js";
import type { JobContext, JobOutcome, JobRunner } from "../types.js";

let dir: string;
let reg: JobRegistry;
let svc: JobService;

beforeEach(() => {
  dir = mkdtempSync(join(tmpdir(), "ui-run-"));
  reg = new JobRegistry(dir);
  const b = new SseBroadcaster();
  b.subscribe("x", () => undefined);
  svc = new JobService(reg, b, dir, () => undefined);
});

function echoRunner(): JobRunner {
  return {
    capability: "echo",
    async run(ctx: JobContext): Promise<JobOutcome> {
      ctx.emitProgress({ examined: 1, valid: 1, verified: 1, elapsedMs: 5 });
      ctx.emitResult({ found: true, note: "echo" });
      return { status: "found", summary: { found: true, note: "echo" }, secret: { name: "password", value: "hunter2" } };
    },
  };
}

describe("JobService", () => {
  it("runs a job to a terminal state, persisting non-secret records", async () => {
    svc.register(echoRunner());
    const rec = svc.start("echo", { passphrase: "hunter2" });
    expect(rec.status).toBe("queued");
    await vi.waitFor(() => expect(reg.get(rec.jobId)?.status).toBe("found"));
    const onDisk = readFileSync(join(dir, "ui", "jobs", `${rec.jobId}.json`), "utf8");
    expect(onDisk).not.toContain("hunter2");
    expect(readdirSync(join(dir, "ui", "jobs")).filter((f) => f.endsWith(".tmp"))).toHaveLength(0);
  });

  it("routes secrets to onSecret, never to the registry", async () => {
    let got: { name: string; value: string } | undefined;
    svc = new JobService(reg, new SseBroadcaster(), dir, (_id, s) => { got = s; });
    svc.register(echoRunner());
    const rec = svc.start("echo", {});
    await vi.waitFor(() => expect(reg.get(rec.jobId)?.secretAvailable).toBe(true));
    expect(got).toEqual({ name: "password", value: "hunter2" });
    expect(readFileSync(join(dir, "ui", "jobs", `${rec.jobId}.json`), "utf8")).not.toContain("hunter2");
  });

  it("fails with a sanitized message when the runner throws", async () => {
    svc.register({ capability: "boom", async run(): Promise<JobOutcome> { throw new Error("engine blew up"); } });
    const rec = svc.start("boom", { passphrase: "hunter2" });
    await vi.waitFor(() => expect(reg.get(rec.jobId)?.status).toBe("failed"));
    expect(reg.get(rec.jobId)?.error).toContain("engine blew up");
  });

  it("cancels cooperatively via ctx.shouldCancel", async () => {
    svc.register({
      capability: "canceller",
      async run(ctx: JobContext): Promise<JobOutcome> {
        for (;;) {
          if (ctx.shouldCancel()) return { status: "cancelled", summary: { found: false, note: "cancelled" } };
          await new Promise((r) => setTimeout(r, 5));
        }
      },
    });
    const rec = svc.start("canceller", {});
    await new Promise((r) => setTimeout(r, 20));
    expect(svc.cancel(rec.jobId)).toBe(true);
    await vi.waitFor(() => expect(reg.get(rec.jobId)?.status).toBe("cancelled"));
  });

  it("start throws for unknown capability; cancel returns false for unknown job", () => {
    expect(() => svc.start("nope", {})).toThrow(/unknown capability/);
    expect(svc.cancel("nope")).toBe(false);
  });
});
