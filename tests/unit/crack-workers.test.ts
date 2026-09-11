// Regression tests for the multi-core (worker-thread) cracking path.
//
// The engine's default is `workers = os.cpus().length` (>= 2), so the
// WorkerPool path is the DEFAULT in production — NOT the single-threaded
// path the other crack tests exercise. A worker that cannot reconstruct the
// correct plugin would resolve as `{ found: false }`: a silent FALSE NEGATIVE
// for any non-Keplr wallet (the review finding that prompted these tests).
//
// These tests guard two things:
//   1. `buildPluginFromType` registers ALL five supported wallet types, so a
//      worker can rebuild the exact verifier the main process used (the precise
//      regression guard for the bug, independent of worker-thread wiring).
//   2. A `workers > 1` run against a NON-Keplr (Metamask) fixture FINDS the
//      password, matching the single-threaded path — so the multi-core path
//      never silently drops the answer.
//
// OFFLINE ONLY: no network access.

import { describe, it, expect, beforeAll, afterAll } from "vitest";
import { readFileSync, writeFileSync, mkdtempSync, rmSync } from "node:fs";
import { tmpdir, cpus } from "node:os";
import { fileURLToPath } from "node:url";
import { join } from "node:path";

import { crack } from "../../src/crack/engine.js";
import { buildPluginFromType } from "../../src/crack/worker.js";
import { KeplrPlugin } from "../../src/plugins/keplr/plugin.js";
import { MetamaskPlugin } from "../../src/plugins/metamask/plugin.js";
import { BitcoinCorePlugin } from "../../src/plugins/bitcoin-core/plugin.js";
import { ElectrumPlugin } from "../../src/plugins/electrum/plugin.js";
import { Bip38Plugin } from "../../src/plugins/bip38/plugin.js";
import type { WalletParams, WalletType } from "../../src/types/wallet.js";
import type { PasswordProfile } from "../../src/types/profile.js";
import { makeProfile } from "./profile-factory.js";

const here = fileURLToPath(import.meta.url);
// here = <root>/tests/unit/crack-workers.test.ts ; fixtures in <root>/tests/fixtures
const METAMASK_FIXTURE = join(here, "..", "..", "fixtures", "metamask", "test-vault.json");
const METAMASK_ANSWERS = join(here, "..", "..", "fixtures", "metamask", "test-answers.json");

function loadAnswers(): { test_password: string } {
  return JSON.parse(readFileSync(METAMASK_ANSWERS, "utf8")) as { test_password: string };
}

// A temp dir for per-test profile JSON + checkpoint files.
let dir: string;
beforeAll(() => {
  dir = mkdtempSync(join(tmpdir(), "crack-workers-test-"));
});
afterAll(() => {
  rmSync(dir, { recursive: true, force: true });
});

function writeProfile(name: string, profile: PasswordProfile): string {
  const path = join(dir, name);
  writeFileSync(path, JSON.stringify(profile, null, 2));
  return path;
}

describe("buildPluginFromType — registers every supported wallet type", () => {
  it("reconstructs the correct plugin for each of the 5 wallet types", () => {
    const mk = (type: WalletType): WalletParams => ({ walletType: type, params: {} });
    // The exact regression: each type must map to its OWN plugin, not throw.
    expect(buildPluginFromType(mk("keplr"))).toBeInstanceOf(KeplrPlugin);
    expect(buildPluginFromType(mk("metamask"))).toBeInstanceOf(MetamaskPlugin);
    expect(buildPluginFromType(mk("bitcoin-core"))).toBeInstanceOf(BitcoinCorePlugin);
    expect(buildPluginFromType(mk("electrum"))).toBeInstanceOf(ElectrumPlugin);
    expect(buildPluginFromType(mk("bip38"))).toBeInstanceOf(Bip38Plugin);
  });

  it("throws for an unregistered type (preserves the throw -> found:false safety)", () => {
    const params: WalletParams = { walletType: "unknown", params: {} };
    expect(() => buildPluginFromType(params)).toThrow();
  });
});

describe("crack() — multi-core path finds a non-Keplr wallet", () => {
  it("FINDS the Metamask password with workers > 1 (the default path)", async () => {
    const { test_password } = loadAnswers();
    // direct_guesses is tried verbatim first => the target is candidate #1.
    const profile = makeProfile({ direct_guesses: [test_password] });
    const profileFile = writeProfile("mm-multi.json", profile);

    const result = await crack(
      {
        walletFile: METAMASK_FIXTURE,
        profileFile,
        workers: Math.max(2, cpus().length), // force the WorkerPool path
        batchSize: 100,
        maxCandidates: 5000,
        checkpointInterval: 1000,
        // Resume path in the temp dir so no checkpoint lands beside the fixture.
        resumeFrom: join(dir, "cp-mm-multi.json"),
      },
      new MetamaskPlugin()
    );

    // The regression the review found: a worker that could not build the
    // Metamask plugin would silently report found:false here.
    expect(result.found).toBe(true);
    expect(result.password).toBe(test_password);
    expect(result.candidatesTested).toBeGreaterThanOrEqual(1);
    expect(result.candidatesTested).toBeLessThanOrEqual(5000);
  });

  it("FINDS a non-Keplr wallet even with an explicit workers=2", async () => {
    const { test_password } = loadAnswers();
    const profile = makeProfile({ direct_guesses: [test_password] });
    const profileFile = writeProfile("mm-two.json", profile);

    const result = await crack(
      {
        walletFile: METAMASK_FIXTURE,
        profileFile,
        workers: 2,
        batchSize: 50,
        maxCandidates: 3000,
        checkpointInterval: 1000,
        resumeFrom: join(dir, "cp-mm-two.json"),
      },
      new MetamaskPlugin()
    );

    expect(result.found).toBe(true);
    expect(result.password).toBe(test_password);
  });
});
