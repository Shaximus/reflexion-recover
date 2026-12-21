import { describe, expect, it } from "vitest";
import { mkdtempSync, readFileSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { secp256k1 } from "@noble/curves/secp256k1";
import { mnemonicToSeedSync } from "bip39";
import { createApp } from "../app.js";
import { loadConfig } from "../config.js";
import { JobRegistry } from "../jobs/registry.js";
import { SseBroadcaster } from "../jobs/broadcaster.js";
import { JobService } from "../jobs/runner.js";
import { SecretVault } from "../secrets/vault.js";
import { keyForensicsRunner } from "./key-forensics.js";

// Provenance: tests/unit/key-forensics.test.ts — the same 1-mask damaged WIF
// pattern (G2 constants: well-known key=1 compressed WIF), the same constructed
// reused-nonce pair (G1/CLI: d=1, k=7, textbook ECDSA equations, pubkey row so
// the recovery set is exactly one), and the same oracle mnemonic as the CLI
// bip85 surface test. Composition follows routes/crack.test.ts.

// Well-known key=1 compressed WIF (tests/unit/key-forensics.test.ts G2).
const WIF_COMPRESSED = "KwDiBf89QgGbjEhKnhXJuH7LrciVrZi3qYjgd9M7rFU73sVHnoWn";

// Oracle mnemonic (tests/unit/key-forensics.test.ts CLI bip85 test). The
// official BIP-85 vectors' root xprv cannot be injected through the CLI
// surface (mnemonic or seed hex only — the repo does not pin its source seed),
// so this test pins the DETERMINISTIC oracle-derived vector: app 2' index 0,
// m/83696968'/2'/0' (computed once; derivation is a pure function of the root).
const ORACLE_MNEMONIC = "fortune balcony kiss bottom dream obey repair legal actress hurdle offer dry";
const BIP85_APP2_WIF = "L1Mo5MaKoNwaxXmHEQRk2wJBqCY1kqP3TY58YXRFFCw6HxErcQNk";
const BIP85_APP2_PATH = "m/83696968'/2'/0'";

const N = secp256k1.CURVE.n;

/** Modular exponentiation helper for the test-side signature construction. */
function pow(base: bigint, exp: bigint, mod: bigint): bigint {
  let result = 1n;
  let b = base % mod;
  let e = exp;
  while (e > 0n) {
    if (e & 1n) result = (result * b) % mod;
    b = (b * b) % mod;
    e >>= 1n;
  }
  return result;
}

function compose() {
  const cfg = loadConfig({ token: null, sessionDir: mkdtempSync(join(tmpdir(), "ui-kf-")) });
  const registry = new JobRegistry(cfg.sessionDir);
  const broadcaster = new SseBroadcaster();
  const vault = new SecretVault();
  const svc = new JobService(registry, broadcaster, cfg.sessionDir, (id, s) => vault.set(id, s.name, s.value));
  svc.register(keyForensicsRunner);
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

async function startJob(app: ReturnType<typeof compose>["app"], params: Record<string, unknown>): Promise<string> {
  const res = await app.request("/api/jobs", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ capability: "key-forensics", params }),
  });
  const body = (await res.json()) as { job: { jobId: string } };
  return body.job.jobId;
}

async function revealSecrets(app: ReturnType<typeof compose>["app"], jobId: string): Promise<{ name: string; value: string }[]> {
  const body = (await (await app.request(`/api/jobs/${jobId}/secrets`)).json()) as {
    secrets: { name: string; value: string }[];
  };
  return body.secrets;
}

describe("key-forensics adapter (job)", () => {
  it("wif-repair: repairs a 1-mask damaged WIF and reveals the repaired WIF from the vault", async () => {
    const { app, svc, vault, cfg } = compose();
    const damaged = WIF_COMPRESSED.slice(0, 26) + "?" + WIF_COMPRESSED.slice(27);
    const jobId = await startJob(app, { mode: "wif-repair", privkey: damaged });
    expect(await pollTerminal(svc, jobId)).toBe("found");
    expect(svc.get(jobId)?.result).toMatchObject({ found: true });
    expect(await revealSecrets(app, jobId)).toEqual([{ name: "wif", value: WIF_COMPRESSED }]);
    expect(vault.get(jobId, "wif")).toBe(WIF_COMPRESSED);
    // The damaged key material travels as `privkey` — SECRET_KEY-matched, so
    // the registry file on disk carries the mask, never the key material.
    const disk = readFileSync(join(cfg.sessionDir, "ui", "jobs", `${jobId}.json`), "utf8");
    expect(disk).toContain('"privkey": "***"');
    expect(disk).not.toContain(WIF_COMPRESSED);
  }, 30000);

  it("nonce-reuse: recovers the private key from a constructed reused-nonce pair", async () => {
    // Construction mirrors the CLI-surface nonce-reuse test: d=1, k=7, two
    // distinct messages sharing r. The pubkey row pins the recovery set to
    // exactly the true key (verification === "pubkey").
    const d = 1n;
    const k = 7n;
    const z1 = 111n;
    const z2 = 222n;
    const r = BigInt("0x" + Buffer.from(secp256k1.getPublicKey(k, true).subarray(0, 32)).toString("hex"));
    const kInv = pow(k, N - 2n, N);
    const s1 = (kInv * ((z1 + r * d) % N)) % N;
    const s2 = (kInv * ((z2 + r * d) % N)) % N;
    const pk = Buffer.from(secp256k1.getPublicKey(d, true)).toString("hex");
    const dir = mkdtempSync(join(tmpdir(), "ui-kf-sigs-"));
    const file = join(dir, "sigs.json");
    writeFileSync(
      file,
      JSON.stringify([
        { z: z1.toString(16), r: r.toString(16), s: s1.toString(16), pubkey: pk },
        { z: z2.toString(16), r: r.toString(16), s: s2.toString(16), pubkey: pk },
      ])
    );
    const { app, svc, vault } = compose();
    const jobId = await startJob(app, { mode: "nonce-reuse", signatures: file });
    expect(await pollTerminal(svc, jobId)).toBe("found");
    expect(await revealSecrets(app, jobId)).toEqual([
      { name: "privateKey", value: "0000000000000000000000000000000000000000000000000000000000000001" },
    ]);
    expect(vault.get(jobId, "privateKey")).toBe("0000000000000000000000000000000000000000000000000000000000000001");
  }, 30000);

  it("bip85: derives the pinned oracle app-2 WIF and never writes the mnemonic to disk", async () => {
    const { app, svc, vault, cfg } = compose();
    const jobId = await startJob(app, {
      mode: "bip85",
      mnemonic: ORACLE_MNEMONIC,
      apps: "2",
      indices: "0",
    });
    expect(await pollTerminal(svc, jobId)).toBe("found");
    expect(await revealSecrets(app, jobId)).toEqual([{ name: BIP85_APP2_PATH, value: BIP85_APP2_WIF }]);
    expect(vault.get(jobId, BIP85_APP2_PATH)).toBe(BIP85_APP2_WIF);
    const disk = readFileSync(join(cfg.sessionDir, "ui", "jobs", `${jobId}.json`), "utf8");
    expect(disk).toContain('"mnemonic": "***"');
    for (const word of ["fortune", "balcony", "hurdle"]) {
      expect(disk).not.toContain(word);
    }
  }, 30000);

  it("bip85 (seedHex): derives the same oracle WIF and never writes the seed to disk", async () => {
    // The BIP-32 seed is the root entropy for the whole derived hierarchy, so
    // the unmasked seedHex on disk would defeat the mnemonic masking above.
    const seedHex = mnemonicToSeedSync(ORACLE_MNEMONIC, "").toString("hex");
    const { app, svc, cfg } = compose();
    const jobId = await startJob(app, { mode: "bip85", seedHex, apps: "2", indices: "0" });
    expect(await pollTerminal(svc, jobId)).toBe("found");
    expect(await revealSecrets(app, jobId)).toEqual([{ name: BIP85_APP2_PATH, value: BIP85_APP2_WIF }]);
    const disk = readFileSync(join(cfg.sessionDir, "ui", "jobs", `${jobId}.json`), "utf8");
    expect(disk).toContain('"seedHex": "***"');
    expect(disk).not.toContain(seedHex);
  }, 30000);

  it("fails fast with a clean error when the mode's required param is missing", async () => {
    const { app, svc } = compose();
    const jobId = await startJob(app, { mode: "wif-repair" });
    expect(await pollTerminal(svc, jobId)).toBe("failed");
    expect(svc.get(jobId)?.error).toContain('requires "privkey"');
  });
});
