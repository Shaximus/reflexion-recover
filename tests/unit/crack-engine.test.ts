// Unit tests for the cracking engine (src/crack/engine.ts).
//
// These tests use ONLY the synthetic Keplr fixture (tests/fixtures/keplr) and a
// password in its known answers file — never the real oracle vault. The engine
// is run single-threaded (workers=1) so results are deterministic.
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
// here = <root>/tests/unit/crack-engine.test.ts
const FIXTURE = join(here, "..", "..", "fixtures", "keplr", "test-vault.json");
const ANSWERS = join(here, "..", "..", "fixtures", "keplr", "test-answers.json");

function loadAnswers(): { test_password: string } {
  return JSON.parse(readFileSync(ANSWERS, "utf8")) as { test_password: string };
}

// A temp dir for the per-test profile JSON files.
let dir: string;
beforeAll(() => {
  dir = mkdtempSync(join(tmpdir(), "crack-engine-test-"));
});
afterAll(() => {
  rmSync(dir, { recursive: true, force: true });
});

function writeProfile(name: string, profile: PasswordProfile): string {
  const path = join(dir, name);
  writeFileSync(path, JSON.stringify(profile, null, 2));
  return path;
}

describe("crack() — single-threaded, deterministic", () => {
  it("FINDS the target password from a profile that guarantees it early", async () => {
    const { test_password } = loadAnswers();
    // direct_guesses is tried verbatim first => the target is candidate #1.
    const profile = makeProfile({ direct_guesses: [test_password] });
    const profileFile = writeProfile("positive.json", profile);

    const result = await crack(
      {
        walletFile: FIXTURE,
        profileFile,
        workers: 1,
        batchSize: 100,
        maxCandidates: 5000,
        checkpointInterval: 1000,
        // resume path in the temp dir so no checkpoint lands beside the fixture.
        resumeFrom: join(dir, "cp-positive.json"),
      },
      plugin
    );

    expect(result.found).toBe(true);
    expect(result.password).toBe(test_password);
    expect(result.candidatesTested).toBeGreaterThanOrEqual(1);
    expect(result.candidatesTested).toBeLessThanOrEqual(5000);
    expect(result.elapsedMs).toBeGreaterThanOrEqual(0);
    expect(Number.isFinite(result.throughput)).toBe(true);
  });

  it("returns found:false when the profile cannot generate the password (bounded)", async () => {
    // Tokens that cannot compose "Keplr_T3st_2024"; maxCandidates keeps it fast.
    const profile = makeProfile({
      names: ["abc", "def", "ghi", "jkl"],
      numbers: ["99", "2024"],
      delimiters: ["_", "-"],
      appended_numbers: ["99"],
      leet_speak: true,
    });
    const profileFile = writeProfile("negative.json", profile);

    const result = await crack(
      {
        walletFile: FIXTURE,
        profileFile,
        workers: 1,
        batchSize: 50,
        maxCandidates: 300,
        checkpointInterval: 100,
        resumeFrom: join(dir, "cp-negative.json"),
      },
      plugin
    );

    expect(result.found).toBe(false);
    expect(result.password).toBeNull();
    expect(result.candidatesTested).toBeLessThanOrEqual(300);
  });

  it("never reports a false positive on a deliberately-wrong candidate set", async () => {
    // Only wrong direct guesses + keyboard walks; none is the real password.
    const profile = makeProfile({
      direct_guesses: ["definitely-wrong-1", "another-wrong-pw"],
      leet_speak: false,
    });
    const profileFile = writeProfile("wrong.json", profile);

    const result = await crack(
      {
        walletFile: FIXTURE,
        profileFile,
        workers: 1,
        batchSize: 100,
        maxCandidates: 20,
        checkpointInterval: 100,
        resumeFrom: join(dir, "cp-wrong.json"),
      },
      plugin
    );

    expect(result.found).toBe(false);
    expect(result.password).toBeNull();
  });

  it("persisted a checkpoint, then resumed without hanging", async () => {
    const profile = makeProfile({
      names: ["abc", "def", "ghi", "jkl"],
      delimiters: ["_", "-"],
      appended_numbers: ["99"],
      leet_speak: true,
    });
    const profileFile = writeProfile("resume.json", profile);
    const checkpointFile = join(dir, "checkpoint.json");

    // Run 1: resumeFrom points at a not-yet-created file -> starts at 0 and
    // writes its progress to that path.
    const run1 = await crack(
      {
        walletFile: FIXTURE,
        profileFile,
        workers: 1,
        batchSize: 50,
        maxCandidates: 100,
        checkpointInterval: 50,
        resumeFrom: checkpointFile,
      },
      plugin
    );
    expect(run1.found).toBe(false);

    // The checkpoint must exist and match the run's candidate count.
    const cp = JSON.parse(readFileSync(checkpointFile, "utf8")) as {
      candidatesTested: number;
    };
    expect(cp.candidatesTested).toBe(run1.candidatesTested);

    // Run 2: resume from the checkpoint. Bounded so it can never hang.
    const run2 = await crack(
      {
        walletFile: FIXTURE,
        profileFile,
        workers: 1,
        batchSize: 50,
        maxCandidates: 150,
        checkpointInterval: 50,
        resumeFrom: checkpointFile,
      },
      plugin
    );
    expect(run2.found).toBe(false);
    expect(run2.candidatesTested).toBeGreaterThanOrEqual(run1.candidatesTested);
    expect(run2.candidatesTested).toBeLessThanOrEqual(150);
  });

  it("survives a plugin whose hashcatLine() throws — CPU path still finds the password", async () => {
    // The GPU fast-path is purely additive: a throwing hashcatLine() must not
    // reject crack(). Falls through to the CPU path, which finds the target
    // (direct_guesses => candidate #1).
    const { test_password } = loadAnswers();
    let hashcatLineCalls = 0;
    const throwingPlugin = Object.assign(
      Object.create(Object.getPrototypeOf(plugin)),
      {
        ...plugin,
        hashcatLine(): { mode: number; line: string } | null {
          hashcatLineCalls++;
          throw new Error("hashcatLine boom");
        },
      }
    );
    const profile = makeProfile({ direct_guesses: [test_password] });
    const profileFile = writeProfile("gpu-throw.json", profile);

    const result = await crack(
      {
        walletFile: FIXTURE,
        profileFile,
        workers: 1,
        batchSize: 100,
        maxCandidates: 5000,
        checkpointInterval: 1000,
        resumeFrom: join(dir, "cp-gpu-throw.json"),
      },
      throwingPlugin
    );

    // GPU block ran only when hashcat is installed on this host; the contract
    // either way is a completed, correct CPU-path crack.
    expect(hashcatLineCalls).toBeLessThanOrEqual(1);
    expect(result.found).toBe(true);
    expect(result.password).toBe(test_password);
  });
});
