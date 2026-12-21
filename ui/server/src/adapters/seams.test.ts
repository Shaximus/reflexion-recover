// M4 Task 1 — progress seam tests.
//
// Two layers:
//   (a) command-level spy tests — runPassphraseCrack/runBrainCrack/crack()/
//       runKeyForensics called DIRECTLY with an additive onProgress spy;
//       each run exhausts a deliberately small candidate space (unknown
//       passphrase / non-matching profile), so the engine's per-batch
//       progress callback fires and the spy receives numeric counters.
//   (b) SSE-level — one adapter test (passphrase-crack) asserting a progress
//       event with counters arrives via broadcaster replay during a composed
//       job (subscribe AFTER the POST; replay makes it race-free).
//
// Composition + fixture provenance follows routes/crack.test.ts and
// adapters/seed-recover.test.ts; the keplr fixture and the non-matching
// profile mirror tests/unit/crack-engine.test.ts.
//
// OFFLINE ONLY: no network access.

import { describe, expect, it } from "vitest";
import { copyFileSync, mkdtempSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { mnemonicToSeedSync } from "bip39";

import { crack } from "../../../../src/crack/index.js";
import { KeplrPlugin } from "../../../../src/plugins/keplr/plugin.js";
import { runBrainCrack } from "../../../../src/cli/commands/brain-crack.js";
import { runPassphraseCrack } from "../../../../src/cli/commands/passphrase-crack.js";
import { runKeyForensics } from "../../../../src/cli/commands/key-forensics.js";
import { deriveAddresses } from "../../../../src/seed-recover/derive.js";
import { brainWalletKey, deriveBrainWalletAddresses } from "../../../../src/brain-wallet/engine.js";
import { createQuietContext } from "../cli-context.js";
import { createApp } from "../app.js";
import { loadConfig } from "../config.js";
import { JobRegistry } from "../jobs/registry.js";
import { SseBroadcaster } from "../jobs/broadcaster.js";
import { JobService } from "../jobs/runner.js";
import { SecretVault } from "../secrets/vault.js";
import { passphraseCrackRunner } from "./passphrase-crack.js";
import { makeProfile } from "../../../../tests/unit/profile-factory.js";
import type { SseEvent } from "../types.js";

const here = fileURLToPath(import.meta.url);
const FIXTURE_VAULT = join(here, "..", "..", "..", "..", "..", "tests", "fixtures", "keplr", "test-vault.json");

// Oracle mnemonic (tests/unit/passphrase-crack.test.ts) + a passphrase the
// not-found profiles below can NEVER produce — the oracle address is derived
// from it so every candidate fails verification and the space exhausts.
const ORACLE_MNEMONIC = "fortune balcony kiss bottom dream obey repair legal actress hurdle offer dry";
const UNGUESSED_PASSPHRASE = "Zebra#99x";

function firstAddress(addrs: { address: string }[]): string {
  const a = addrs[0];
  if (a === undefined) throw new Error("test setup: no derived address");
  return a.address;
}

const ORACLE_BTC = firstAddress(deriveAddresses(mnemonicToSeedSync(ORACLE_MNEMONIC, UNGUESSED_PASSPHRASE), "btc", 1));
const BRAIN_BTC = firstAddress(deriveBrainWalletAddresses(brainWalletKey(UNGUESSED_PASSPHRASE), "btc"));

// Key-forensics repair seam: the engine reports every PROGRESS_EVERY = 1,000,000
// examined candidates (src/key-forensics/repair-engine.ts), so a small profile
// (e.g. 2 masks = 3,364 combos) can never fire the callback. This 4-mask
// damaged well-known key=1 WIF (tests/unit/key-forensics.test.ts G2) has its
// true fill at enumeration index 1,177,750 — the loop must examine past the
// 1,000,000 boundary before reaching it: exactly ONE emission, ~10s runtime.
// (Masks sit at positions 22,31,39,44; the index = Σ digit·58^k of the true
// characters at those positions in left-to-right order.)
const DAMAGED_WIF_4MASK = "KwDiBf89QgGbjEhKnhXJuH?LrciVrZi?qYjgd9M?rFU7?sVHnoWn";

const dir = mkdtempSync(join(tmpdir(), "ui-seams-"));

function writeProfile(name: string, profile: ReturnType<typeof makeProfile>): string {
  const path = join(dir, name);
  writeFileSync(path, JSON.stringify(profile, null, 2));
  return path;
}

async function pollTerminal(svc: JobService, jobId: string): Promise<string> {
  for (let i = 0; i < 600; i++) {
    const rec = svc.get(jobId);
    if (rec !== null && ["found", "not-found", "failed", "cancelled"].includes(rec.status)) return rec.status;
    await new Promise((r) => setTimeout(r, 50));
  }
  return "timeout";
}

describe("command-level progress seams (spy tests)", () => {
  it("runPassphraseCrack fires onProgress with {tested, elapsedMs} on exhaustion", async () => {
    const { ctx } = createQuietContext(dir);
    const profileFile = writeProfile("pass-exhaust.json", makeProfile({ direct_guesses: ["not-the-passphrase", "another-wrong-guess"] }));
    const calls: { tested: number; elapsedMs: number }[] = [];
    const outcome = await runPassphraseCrack({
      mnemonic: ORACLE_MNEMONIC,
      address: ORACLE_BTC,
      coin: "btc",
      profile: profileFile,
      onProgress: (p) => { calls.push(p); },
      ctx,
    });
    expect(outcome.ok).toBe(true);
    expect(outcome.found).toBe(false);
    expect(calls.length).toBeGreaterThanOrEqual(1);
    for (const c of calls) {
      expect(Number.isFinite(c.tested)).toBe(true);
      expect(c.tested).toBeGreaterThanOrEqual(1);
      expect(c.elapsedMs).toBeGreaterThanOrEqual(0);
    }
  }, 60000);

  it("runBrainCrack fires onProgress with {tested, elapsedMs} on exhaustion", async () => {
    const { ctx } = createQuietContext(dir);
    const profileFile = writeProfile("brain-exhaust.json", makeProfile({ direct_guesses: ["not-the-passphrase", "another-wrong-guess"] }));
    const calls: { tested: number; elapsedMs: number }[] = [];
    const outcome = await runBrainCrack({
      address: BRAIN_BTC,
      coin: "btc",
      profile: profileFile,
      onProgress: (p) => { calls.push(p); },
      ctx,
    });
    expect(outcome.ok).toBe(true);
    expect(outcome.found).toBe(false);
    expect(calls.length).toBeGreaterThanOrEqual(1);
    for (const c of calls) {
      expect(Number.isFinite(c.tested)).toBe(true);
      expect(c.tested).toBeGreaterThanOrEqual(1);
      expect(c.elapsedMs).toBeGreaterThanOrEqual(0);
    }
  }, 60000);

  it("crack() fires onProgress with {candidatesTested} per verified batch", async () => {
    const walletFile = join(dir, "test-vault.json");
    copyFileSync(FIXTURE_VAULT, walletFile);
    // Non-matching profile (tokens cannot compose the fixture password) —
    // mirrors tests/unit/crack-engine.test.ts; small batches force multiple
    // verified-batch emissions before exhaustion.
    const profileFile = writeProfile(
      "seams-negative.json",
      makeProfile({
        names: ["abc", "def", "ghi", "jkl"],
        numbers: ["99", "2024"],
        delimiters: ["_", "-"],
        appended_numbers: ["99"],
        leet_speak: true,
      })
    );
    const calls: number[] = [];
    const result = await crack(
      {
        walletFile,
        profileFile,
        workers: 1,
        batchSize: 10,
        maxCandidates: 100,
        checkpointInterval: 100,
        resumeFrom: join(dir, "cp-seams.json"),
        onProgress: (p) => { calls.push(p.candidatesTested); },
      },
      new KeplrPlugin()
    );
    expect(result.found).toBe(false);
    expect(calls.length).toBeGreaterThanOrEqual(1);
    for (const n of calls) {
      expect(Number.isFinite(n)).toBe(true);
      expect(n).toBeGreaterThanOrEqual(1);
    }
    // Counts are monotonically increasing running totals.
    for (let i = 1; i < calls.length; i++) {
      expect((calls[i] as number)).toBeGreaterThan(calls[i - 1] as number);
    }
  }, 30000);

  it("runKeyForensics wif-repair fires onProgress with examined counts", async () => {
    const { ctx } = createQuietContext(dir);
    const seen: number[] = [];
    const result = await runKeyForensics({
      mode: "wif-repair",
      key: DAMAGED_WIF_4MASK,
      maxUnknown: 4,
      onProgress: (n) => { seen.push(n); },
      ctx,
    });
    expect(result.ok).toBe(true);
    expect(seen.length).toBeGreaterThanOrEqual(1);
    for (const n of seen) {
      expect(Number.isFinite(n)).toBe(true);
      expect(n).toBeGreaterThanOrEqual(1_000_000); // PROGRESS_EVERY cadence
    }
  }, 90000);
});

describe("SSE-level progress seam (passphrase-crack adapter)", () => {
  it("emits progress events with counters via broadcaster replay during a job", async () => {
    const cfg = loadConfig({ token: null, sessionDir: mkdtempSync(join(tmpdir(), "ui-seams-app-")) });
    const registry = new JobRegistry(cfg.sessionDir);
    const broadcaster = new SseBroadcaster();
    const vault = new SecretVault();
    const svc = new JobService(registry, broadcaster, cfg.sessionDir, (id, s) => vault.set(id, s.name, s.value));
    svc.register(passphraseCrackRunner);
    const app = createApp(cfg, { jobsService: svc, broadcaster, vault });

    const profileFile = writeProfile("sse-exhaust.json", makeProfile({ direct_guesses: ["not-the-passphrase", "another-wrong-guess"] }));
    const res = await app.request("/api/jobs", {
      method: "POST", headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        capability: "passphrase-crack",
        params: { mnemonic: ORACLE_MNEMONIC, address: ORACLE_BTC, coin: "btc", profileFile },
      }),
    });
    expect(res.status).toBe(202);
    const { job } = (await res.json()) as { job: { jobId: string } };

    // Subscribe AFTER the POST — replay delivers every event from the start.
    const events: SseEvent[] = [];
    broadcaster.subscribe(job.jobId, (e) => { events.push(e); });

    expect(await pollTerminal(svc, job.jobId)).toBe("not-found");
    const progressEvents = events.filter((e) => e.event === "progress");
    expect(progressEvents.length).toBeGreaterThanOrEqual(1);
    const data = progressEvents[0]?.data as { tested?: number; elapsedMs?: number };
    expect(typeof data.tested).toBe("number");
    expect((data.tested as number)).toBeGreaterThanOrEqual(1);
    expect(typeof data.elapsedMs).toBe("number");
    // The registry record carries the same live counters.
    expect(svc.get(job.jobId)?.progress).toMatchObject({ tested: expect.any(Number), elapsedMs: expect.any(Number) });
  }, 60000);
});
