// Unit tests for crack() cooperative cancellation (src/crack/engine.ts).
//
// Mirrors tests/unit/seed-recover-cancel.test.ts. crack() exposes NO progress
// callback (the live progress bar is the internal ProgressRenderer), so the
// cancel signal is timer-based: shouldCancel flips true after a wall-clock
// deadline. The non-matching profile below spans a large candidate space
// (measured ~2900 cand/s with KeplrPlugin on Ark), so a 10000-candidate run
// lasts ~3.5s and a 300ms deadline cancels mid-run with wide margin — the
// run can only finish first if the host were ~12x faster than measured.
//
// These tests use ONLY the synthetic Keplr fixture (tests/fixtures/keplr) —
// never the real oracle vault. Single-threaded (workers=1), GPU path disabled,
// so results are deterministic.
//
// OFFLINE ONLY: no network access.

import { describe, it, expect, beforeAll, afterAll } from "vitest";
import { readFileSync, writeFileSync, mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";

import { crack } from "../../src/crack/engine.js";
import { KeplrPlugin } from "../../src/plugins/keplr/plugin.js";
import type { PasswordProfile } from "../../src/types/profile.js";
import { makeProfile } from "./profile-factory.js";

const plugin = new KeplrPlugin();

const here = fileURLToPath(import.meta.url);
// here = <root>/tests/unit/crack-cancel.test.ts
const FIXTURE = join(here, "..", "..", "fixtures", "keplr", "test-vault.json");
const ANSWERS = join(here, "..", "..", "fixtures", "keplr", "test-answers.json");

let dir: string;
beforeAll(() => {
  dir = mkdtempSync(join(tmpdir(), "crack-cancel-test-"));
});
afterAll(() => {
  rmSync(dir, { recursive: true, force: true });
});

function writeProfile(name: string, profile: PasswordProfile): string {
  const path = join(dir, name);
  writeFileSync(path, JSON.stringify(profile, null, 2));
  return path;
}

describe("crack() cancellation", () => {
  it("stops at a batch boundary when shouldCancel flips true mid-run", async () => {
    // Tokens that cannot compose "Keplr_T3st_2024": the run never finds the
    // password, so only cancellation can end it (before maxCandidates).
    const profile = makeProfile({
      names: ["abc", "def", "ghi", "jkl"],
      numbers: ["12", "34", "56", "78"],
      delimiters: ["_", "-"],
      appended_numbers: ["1", "2", "3"],
      leet_speak: true,
    });
    const profileFile = writeProfile("cancel.json", profile);
    const deadline = Date.now() + 300;
    const result = await crack(
      {
        walletFile: FIXTURE,
        profileFile,
        workers: 1,
        batchSize: 100,
        maxCandidates: 10000,
        checkpointInterval: 500,
        // resume path in the temp dir so no checkpoint lands beside the fixture.
        resumeFrom: join(dir, "cp-cancel.json"),
        gpu: false,
        shouldCancel: () => Date.now() > deadline,
      },
      plugin
    );

    expect(result.cancelled).toBe(true);
    expect(result.found).toBe(false);
    expect(result.password).toBeNull();
    expect(result.candidatesTested).toBeGreaterThan(0);
    // Cancelled mid-run: the full 10000-candidate sweep was never reached.
    expect(result.candidatesTested).toBeLessThan(10000);
  });

  it("control run without shouldCancel completes and finds the password", async () => {
    const answers = JSON.parse(readFileSync(ANSWERS, "utf8")) as { test_password: string };
    // direct_guesses is tried verbatim first => the target is candidate #1.
    const profile = makeProfile({ direct_guesses: [answers.test_password] });
    const profileFile = writeProfile("control.json", profile);

    const result = await crack(
      {
        walletFile: FIXTURE,
        profileFile,
        workers: 1,
        batchSize: 100,
        maxCandidates: 5000,
        checkpointInterval: 1000,
        resumeFrom: join(dir, "cp-control.json"),
        gpu: false,
      },
      plugin
    );

    expect(result.found).toBe(true);
    expect(result.password).toBe(answers.test_password);
    expect(result.cancelled).toBeFalsy();
  });
});
