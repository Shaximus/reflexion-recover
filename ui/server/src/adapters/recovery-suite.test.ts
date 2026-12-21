import { describe, expect, it } from "vitest";
import { mkdtempSync, readFileSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { mnemonicToSeedSync } from "bip39";
import { createApp } from "../app.js";
import { loadConfig } from "../config.js";
import { JobRegistry } from "../jobs/registry.js";
import { SseBroadcaster } from "../jobs/broadcaster.js";
import { JobService } from "../jobs/runner.js";
import { SecretVault } from "../secrets/vault.js";
import { passphraseCrackRunner } from "./passphrase-crack.js";
import { brainCrackRunner } from "./brain-crack.js";
import { deriveAddresses } from "../../../../src/seed-recover/derive.js";
import {
  brainWalletKey,
  deriveBrainWalletAddresses,
} from "../../../../src/brain-wallet/engine.js";
import { makeProfile } from "../../../../tests/unit/profile-factory.js";

// Provenance: tests/unit/passphrase-crack.test.ts (oracle mnemonic +
// MirrorBreak77# + derive.ts oracle addresses) and tests/unit/brain-wallet.test.ts
// (SHA256("correct horse battery staple") published BTC address 1JwSSubhmg6iPtRjtyqhUYYH7bZg3Lfy1T).
// Same direct-guess profile trick as routes/crack.test.ts: the answer sits in
// direct_guesses so it is candidate #1.

const ORACLE_MNEMONIC =
  "fortune balcony kiss bottom dream obey repair legal actress hurdle offer dry";
const PASSPHRASE = "MirrorBreak77#";

// ORACLE_COSMOS: oracle mnemonic + PASSPHRASE -> m/44'/118'/0'/0/0
// (derived locally via mnemonicToSeedSync + derive.ts, mirroring the unit test).
const ORACLE_COSMOS = deriveAddresses(
  mnemonicToSeedSync(ORACLE_MNEMONIC, PASSPHRASE),
  "cosmos",
  1
)[0]?.address;

// A DIFFERENT cosmos address for the same mnemonic — derived from a passphrase
// the profile cannot produce (the not-found oracle).
const OTHER_PASSPHRASE_COSMOS = deriveAddresses(
  mnemonicToSeedSync(ORACLE_MNEMONIC, "Zebra#99x"),
  "cosmos",
  1
)[0]?.address;

// The published brain-wallet vector pinned in tests/unit/brain-wallet.test.ts.
const FAMOUS_PASSPHRASE = "correct horse battery staple";
const FAMOUS_BTC = "1JwSSubhmg6iPtRjtyqhUYYH7bZg3Lfy1T";

// A BTC address whose passphrase the brain-crack profile cannot produce:
// uncompressed P2PKH of SHA256("Zebra#99x"), derived via the engine pipeline.
const OTHER_BRAIN_BTC = deriveBrainWalletAddresses(
  brainWalletKey("Zebra#99x"),
  "btc"
).find((d) => d.format === "legacy-uncompressed")?.address;

function compose() {
  const cfg = loadConfig({ token: null, sessionDir: mkdtempSync(join(tmpdir(), "ui-recovery-")) });
  const registry = new JobRegistry(cfg.sessionDir);
  const broadcaster = new SseBroadcaster();
  const vault = new SecretVault();
  const svc = new JobService(registry, broadcaster, cfg.sessionDir, (id, s) => vault.set(id, s.name, s.value));
  svc.register(passphraseCrackRunner);
  svc.register(brainCrackRunner);
  return { app: createApp(cfg, { jobsService: svc, broadcaster, vault }), cfg, svc, vault };
}

async function pollTerminal(svc: JobService, jobId: string): Promise<string> {
  for (let i = 0; i < 600; i++) {
    const rec = svc.get(jobId);
    if (rec !== null && ["found", "not-found", "failed", "cancelled"].includes(rec.status)) return rec.status;
    await new Promise((r) => setTimeout(r, 50));
  }
  return "timeout";
}

async function startJob(app: ReturnType<typeof compose>["app"], capability: string, params: Record<string, unknown>): Promise<string> {
  const res = await app.request("/api/jobs", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ capability, params }),
  });
  const body = (await res.json()) as { job: { jobId: string } };
  return body.job.jobId;
}

/** Write a direct-guess profile to a temp file; returns its path. */
function writeProfile(name: string, guesses: string[]): string {
  const dir = mkdtempSync(join(tmpdir(), "ui-recovery-profile-"));
  const path = join(dir, name);
  writeFileSync(path, JSON.stringify(makeProfile({ direct_guesses: guesses })));
  return path;
}

describe("passphrase-crack adapter (job)", () => {
  it("cracks the oracle mnemonic's passphrase and reveals it from the vault", async () => {
    const { app, svc, vault } = compose();
    const jobId = await startJob(app, "passphrase-crack", {
      mnemonic: ORACLE_MNEMONIC,
      address: ORACLE_COSMOS,
      coin: "cosmos",
      profileFile: writeProfile("profile.json", [PASSPHRASE]),
    });
    expect(await pollTerminal(svc, jobId)).toBe("found");
    const rec = svc.get(jobId);
    expect(rec?.result).toMatchObject({ found: true, passphraseRecovered: true, coin: "cosmos", address: ORACLE_COSMOS });
    const secrets = (await (await app.request(`/api/jobs/${jobId}/secrets`)).json()) as {
      secrets: { name: string; value: string }[];
    };
    expect(secrets).toEqual({ secrets: [{ name: "passphrase", value: PASSPHRASE }] });
    expect(vault.get(jobId, "passphrase")).toBe(PASSPHRASE);
  }, 30000);

  it("never writes the mnemonic or the passphrase to the registry file on disk", async () => {
    const { app, svc, cfg } = compose();
    const jobId = await startJob(app, "passphrase-crack", {
      mnemonic: ORACLE_MNEMONIC,
      address: ORACLE_COSMOS,
      coin: "cosmos",
      profileFile: writeProfile("profile.json", [PASSPHRASE]),
    });
    await pollTerminal(svc, jobId);
    const disk = readFileSync(join(cfg.sessionDir, "ui", "jobs", `${jobId}.json`), "utf8");
    // Params carry the mnemonic under a SECRET_KEY-matched key (masked "***");
    // the passphrase lives in the vault only.
    expect(disk).not.toContain(PASSPHRASE);
    for (const word of ["fortune", "balcony", "hurdle"]) {
      expect(disk).not.toContain(word);
    }
    expect(disk).toContain("\"mnemonic\": \"***\"");
  }, 30000);

  it("reports not-found for a wrong address (beyond the profile's passphrase)", async () => {
    const { app, svc } = compose();
    const jobId = await startJob(app, "passphrase-crack", {
      mnemonic: ORACLE_MNEMONIC,
      address: OTHER_PASSPHRASE_COSMOS,
      coin: "cosmos",
      profileFile: writeProfile("profile.json", [PASSPHRASE]),
    });
    expect(await pollTerminal(svc, jobId)).toBe("not-found");
    expect(svc.get(jobId)?.result).toMatchObject({ found: false, passphraseRecovered: false });
  }, 30000);

  it("rejects invalid params with a clean failed outcome", async () => {
    const { app, svc } = compose();
    const jobId = await startJob(app, "passphrase-crack", { address: "x", coin: "btc" });
    expect(await pollTerminal(svc, jobId)).toBe("failed");
    expect(svc.get(jobId)?.error).toContain("invalid params");
  });
});

describe("brain-crack adapter (job)", () => {
  it("cracks the published SHA256 brain-wallet passphrase and reveals it from the vault", async () => {
    const { app, svc, vault } = compose();
    const jobId = await startJob(app, "brain-crack", {
      address: FAMOUS_BTC,
      coin: "btc",
      profileFile: writeProfile("profile.json", [FAMOUS_PASSPHRASE]),
    });
    expect(await pollTerminal(svc, jobId)).toBe("found");
    const rec = svc.get(jobId);
    expect(rec?.result).toMatchObject({ found: true, passphraseRecovered: true, coin: "btc", address: FAMOUS_BTC });
    const secrets = (await (await app.request(`/api/jobs/${jobId}/secrets`)).json()) as {
      secrets: { name: string; value: string }[];
    };
    expect(secrets).toEqual({ secrets: [{ name: "passphrase", value: FAMOUS_PASSPHRASE }] });
    expect(vault.get(jobId, "passphrase")).toBe(FAMOUS_PASSPHRASE);
  }, 30000);

  it("reports not-found for a wrong address", async () => {
    const { app, svc } = compose();
    const jobId = await startJob(app, "brain-crack", {
      address: OTHER_BRAIN_BTC,
      coin: "btc",
      profileFile: writeProfile("profile.json", [FAMOUS_PASSPHRASE]),
    });
    expect(await pollTerminal(svc, jobId)).toBe("not-found");
    expect(svc.get(jobId)?.result).toMatchObject({ found: false, passphraseRecovered: false });
  }, 30000);

  it("rejects invalid params with a clean failed outcome", async () => {
    const { app, svc } = compose();
    const jobId = await startJob(app, "brain-crack", { coin: "cosmos", profileFile: "x.json" });
    expect(await pollTerminal(svc, jobId)).toBe("failed");
    expect(svc.get(jobId)?.error).toContain("invalid params");
  });
});
