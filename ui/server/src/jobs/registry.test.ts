import { describe, expect, it, beforeEach } from "vitest";
import { mkdtempSync, readFileSync, readdirSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { JobRegistry, maskParams } from "./registry.js";

let dir: string;
let reg: JobRegistry;

beforeEach(() => {
  dir = mkdtempSync(join(tmpdir(), "ui-jobs-"));
  reg = new JobRegistry(dir);
});

describe("maskParams", () => {
  it("masks secret-like keys recursively", () => {
    expect(maskParams({ passphrase: "hunter2", phrase: ["fortune", "balcony"], coin: "cosmos", nested: { password: "x", n: 1 }, arr: ["keep", { mnemonic: "twelve words" }] }))
      .toEqual({ passphrase: "***", phrase: ["***", "***"], coin: "cosmos", nested: { password: "***", n: 1 }, arr: ["keep", { mnemonic: "***" }] });
  });
});

describe("JobRegistry", () => {
  it("creates, transitions, persists and reloads records", () => {
    const rec = reg.create("j1", "seed-recover", { passphrase: "hunter2", coin: "cosmos" });
    expect(rec.status).toBe("queued");
    expect(rec.params).toEqual({ passphrase: "***", coin: "cosmos" });
    const done = reg.transition("j1", { status: "found", result: { found: true, candidatesTested: 2048 }, secretAvailable: true });
    expect(done.status).toBe("found");
    const reloaded = new JobRegistry(dir).get("j1");
    expect(reloaded?.status).toBe("found");
    expect(reloaded?.params).toEqual({ passphrase: "***", coin: "cosmos" });
    const onDisk = readFileSync(join(dir, "ui", "jobs", "j1.json"), "utf8");
    expect(onDisk).not.toContain("hunter2");
    expect(readdirSync(join(dir, "ui", "jobs")).filter((f) => f.endsWith(".tmp"))).toHaveLength(0);
  });

  it("throws on transition of unknown job", () => {
    expect(() => reg.transition("nope", { status: "running" })).toThrow(/unknown job/);
  });

  it("lists newest first", async () => {
    reg.create("a", "x", {});
    await new Promise((r) => setTimeout(r, 5));
    reg.create("b", "x", {});
    expect(reg.list().map((r) => r.jobId)).toEqual(["b", "a"]);
  });

  it("marks queued/running jobs interrupted on boot", () => {
    reg.create("j1", "x", {});
    reg.transition("j1", { status: "running" });
    reg.create("j2", "x", {});
    reg.transition("j2", { status: "found", result: { found: true } });
    reg.markInterruptedOnBoot();
    const fresh = new JobRegistry(dir);
    expect(fresh.get("j1")?.status).toBe("interrupted");
    expect(fresh.get("j2")?.status).toBe("found");
  });
});
