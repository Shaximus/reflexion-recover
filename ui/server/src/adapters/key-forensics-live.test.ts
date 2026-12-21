// Throughput-debt Task 4 — key-forensics live SSE counters + cancellation.
//
// Two SSE-level tests against the composed app (composition + fixture
// provenance follows seams.test.ts):
//   (a) LIVE COUNTERS — a wif-repair job streams progress events with the
//       running examined count while the job is still running (≥1 event with
//       examined >= PROGRESS_EVERY arrives BEFORE the terminal event), and the
//       job eventually reaches a terminal status.
//   (b) CANCEL — after the first progress event arrives, POST cancel; the job
//       reaches the terminal status "cancelled" quickly (the repair engine
//       consults shouldCancel every CANCEL_CHECK_EVERY candidates).
//
// Fixture: the 4-mask damaged well-known key=1 WIF from the M4 seam test
// (adapters/seams.test.ts) — its true fill sits at enumeration index
// 1,177,750, so the loop must examine past the 1,000,000 boundary before
// reaching it: exactly ONE progress emission, ~10s runtime. (Masks sit at
// positions 22,31,39,44; the index = Σ digit·58^k of the true characters at
// those positions in left-to-right order.) Copied verbatim from seams.test.ts.
//
// Subscribe-after-POST follows the broadcaster replay contract (SseBroadcaster
// replays every event from the start), which makes the assertion race-free.
//
// OFFLINE ONLY: no network access.

import { describe, expect, it } from "vitest";
import { mkdtempSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

import { createApp } from "../app.js";
import { loadConfig } from "../config.js";
import { JobRegistry } from "../jobs/registry.js";
import { SseBroadcaster } from "../jobs/broadcaster.js";
import { JobService } from "../jobs/runner.js";
import { SecretVault } from "../secrets/vault.js";
import { keyForensicsRunner } from "./key-forensics.js";
import type { SseEvent } from "../types.js";

// Copied from adapters/seams.test.ts (provenance: the M4 progress-seam test's
// 4-mask precomputed WIF — true fill at enumeration index 1,177,750).
const DAMAGED_WIF_4MASK = "KwDiBf89QgGbjEhKnhXJuH?LrciVrZi?qYjgd9M?rFU7?sVHnoWn";

function startRepairFixture(params: Record<string, unknown>): string {
  return JSON.stringify({ capability: "key-forensics", params });
}

describe("key-forensics live SSE counters + cancel", () => {
  it("streams progress with examined counts before terminal, then completes", async () => {
    const cfg = loadConfig({ token: null, sessionDir: mkdtempSync(join(tmpdir(), "ui-kf-live-a-")) });
    const registry = new JobRegistry(cfg.sessionDir);
    const broadcaster = new SseBroadcaster();
    const vault = new SecretVault();
    const svc = new JobService(registry, broadcaster, cfg.sessionDir, (id, s) => vault.set(id, s.name, s.value));
    svc.register(keyForensicsRunner);
    const app = createApp(cfg, { jobsService: svc, broadcaster, vault });

    const res = await app.request("/api/jobs", {
      method: "POST", headers: { "Content-Type": "application/json" },
      body: startRepairFixture({ mode: "wif-repair", privkey: DAMAGED_WIF_4MASK }),
    });
    expect(res.status).toBe(202);
    const { job } = (await res.json()) as { job: { jobId: string } };

    const events: SseEvent[] = [];
    broadcaster.subscribe(job.jobId, (e) => { events.push(e); });

    // Poll until terminal.
    let terminal = "timeout";
    for (let i = 0; i < 2400; i++) {
      const rec = svc.get(job.jobId);
      if (rec !== null && ["found", "not-found", "failed", "cancelled"].includes(rec.status)) {
        terminal = rec.status;
        break;
      }
      await new Promise((r) => setTimeout(r, 50));
    }
    // The fixture's true fill (index 1,177,750) is a valid compressed WIF for
    // key=1: the early-exit repair finds it (seams.test.ts asserts result.ok).
    expect(terminal).toBe("found");

    // A progress event with examined >= PROGRESS_EVERY (1,000,000) arrived
    // while the job was still running — BEFORE the terminal "done" event.
    const doneIdx = events.findIndex((e) => e.event === "done");
    expect(doneIdx).toBeGreaterThan(-1);
    const progressIdx = events.findIndex(
      (e) => e.event === "progress" &&
        typeof (e.data as { examined?: number }).examined === "number" &&
        (e.data as { examined: number }).examined >= 1_000_000
    );
    expect(progressIdx).toBeGreaterThanOrEqual(0);
    expect(progressIdx).toBeLessThan(doneIdx);
  }, 120000);

  it("cancel after the first progress event reaches the terminal status cancelled", async () => {
    const cfg = loadConfig({ token: null, sessionDir: mkdtempSync(join(tmpdir(), "ui-kf-live-b-")) });
    const registry = new JobRegistry(cfg.sessionDir);
    const broadcaster = new SseBroadcaster();
    const vault = new SecretVault();
    const svc = new JobService(registry, broadcaster, cfg.sessionDir, (id, s) => vault.set(id, s.name, s.value));
    svc.register(keyForensicsRunner);
    const app = createApp(cfg, { jobsService: svc, broadcaster, vault });

    const res = await app.request("/api/jobs", {
      method: "POST", headers: { "Content-Type": "application/json" },
      body: startRepairFixture({ mode: "wif-repair", privkey: DAMAGED_WIF_4MASK }),
    });
    expect(res.status).toBe(202);
    const { job } = (await res.json()) as { job: { jobId: string } };

    const events: SseEvent[] = [];
    broadcaster.subscribe(job.jobId, (e) => { events.push(e); });

    // Wait for the first progress event (fires at examined = 1,000,000),
    // then cancel.
    let sawProgress = false;
    for (let i = 0; i < 3000; i++) {
      if (events.some((e) => e.event === "progress")) { sawProgress = true; break; }
      await new Promise((r) => setTimeout(r, 20));
    }
    expect(sawProgress).toBe(true);

    const cancelRes = await app.request(`/api/jobs/${job.jobId}/cancel`, { method: "POST" });
    expect(cancelRes.status).toBe(200);

    // The engine consults shouldCancel every CANCEL_CHECK_EVERY (10,000)
    // candidates — well under a second of enumeration after the cancel POST.
    let terminal = "timeout";
    for (let i = 0; i < 1500; i++) {
      const rec = svc.get(job.jobId);
      if (rec !== null && ["found", "not-found", "failed", "cancelled"].includes(rec.status)) {
        terminal = rec.status;
        break;
      }
      await new Promise((r) => setTimeout(r, 20));
    }
    expect(terminal).toBe("cancelled");
    expect(svc.get(job.jobId)?.result).toMatchObject({ found: false, note: "cancelled" });
  }, 120000);
});
