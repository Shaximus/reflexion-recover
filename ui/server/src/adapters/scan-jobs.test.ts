import { describe, expect, it } from "vitest";
import { mkdtempSync, readFileSync, readdirSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { createApp } from "../app.js";
import { loadConfig } from "../config.js";
import { JobRegistry } from "../jobs/registry.js";
import { SseBroadcaster } from "../jobs/broadcaster.js";
import { JobService } from "../jobs/runner.js";
import { SecretVault } from "../secrets/vault.js";
import { artifactsRunner } from "./artifacts.js";
import { forensicsRunner } from "./forensics.js";

// Provenance: the oracle 12-word mnemonic and the synthetic-image buffer
// pattern mirror tests/unit/forensic-scanner.test.ts; the composition follows
// adapters/recovery-suite.test.ts. Secret content lives ONLY in the scanner's
// outputDir files — the registry record must stay clean of the words.

const ORACLE_12 =
  "fortune balcony kiss bottom dream obey repair legal actress hurdle offer dry";

// Well-known key=1 mainnet compressed WIF (tests/unit/forensic-scanner.test.ts).
const WIF_COMPRESSED = "KwDiBf89QgGbjEhKnhXJuH7LrciVrZi3qYjgd9M7rFU73sVHnoWn";

function compose(allowedRoots?: string[]) {
  const sessionDir = mkdtempSync(join(tmpdir(), "ui-scan-jobs-"));
  const cfg = loadConfig(allowedRoots === undefined ? { token: null, sessionDir } : { token: null, sessionDir, allowedRoots });
  const registry = new JobRegistry(cfg.sessionDir);
  const broadcaster = new SseBroadcaster();
  const vault = new SecretVault();
  const svc = new JobService(registry, broadcaster, cfg.sessionDir, (id, s) => vault.set(id, s.name, s.value), cfg.allowedRoots);
  svc.register(artifactsRunner);
  svc.register(forensicsRunner);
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

describe("artifacts adapter (job)", () => {
  it("scans a shell-history file, writes the secret under the default outputDir, keeps the registry clean", async () => {
    const input = mkdtempSync(join(tmpdir(), "ui-scan-input-"));
    writeFileSync(join(input, ".bash_history"), `ls\nssh ark@localhost\n# ${ORACLE_12}\n`);
    const { app, svc, cfg } = compose();
    const jobId = await startJob(app, "artifacts", { paths: [input] });
    expect(await pollTerminal(svc, jobId)).toBe("found");
    const rec = svc.get(jobId);
    expect(rec?.result).toMatchObject({ found: true, hitCount: expect.any(Number), scannedFileCount: 1 });
    expect((rec?.result as { hitCount: number }).hitCount).toBeGreaterThanOrEqual(1);

    // Default outputDir: <sessionDir>/ui/artifacts-output — created by the
    // scanner; the bare secret lands in a per-type subdir file.
    const shellDir = join(cfg.sessionDir, "ui", "artifacts-output", "shell");
    const files = readdirSync(shellDir);
    expect(files.length).toBeGreaterThanOrEqual(1);
    const contents = files.map((f) => readFileSync(join(shellDir, f), "utf8"));
    expect(contents.some((c) => c.includes(ORACLE_12))).toBe(true);

    // The registry record never carries the secret words: params are only
    // paths + type; the summary carries counts + outputDir.
    const disk = readFileSync(join(cfg.sessionDir, "ui", "jobs", `${jobId}.json`), "utf8");
    for (const word of ["fortune", "balcony", "hurdle"]) {
      expect(disk).not.toContain(word);
    }
    expect((rec?.result as { outputDir: string }).outputDir).toBe(join(cfg.sessionDir, "ui", "artifacts-output"));
  }, 30000);
});

describe("forensics adapter (job)", () => {
  it("carves the oracle mnemonic from a synthetic image into the default outputDir", async () => {
    // candidateCount counts STRUCTURAL fragments (signature + detectWallet),
    // while plaintext hits land as separate carved .txt files — so the fixture
    // embeds BOTH: an electrum-classifiable JSON block (tests/unit/forensics
    // .test.ts pattern: wallet_type signature) and the oracle mnemonic + WIF.
    const electrum = Buffer.from(
      JSON.stringify({
        wallet_type: "standard",
        keystore: { type: "bip32", seed_encrypted: true },
      }),
      "utf8"
    );
    const input = mkdtempSync(join(tmpdir(), "ui-scan-image-"));
    const imagePath = join(input, "image.bin");
    writeFileSync(
      imagePath,
      Buffer.concat([
        Buffer.from("garbage prefix "),
        Buffer.from(ORACLE_12, "utf8"),
        Buffer.from(" tail "),
        Buffer.from(WIF_COMPRESSED, "utf8"),
        Buffer.from(" tail2 "),
        electrum,
      ])
    );
    const { app, svc, cfg } = compose();
    const jobId = await startJob(app, "forensics", { image: imagePath });
    expect(await pollTerminal(svc, jobId)).toBe("found");
    const rec = svc.get(jobId);
    expect((rec?.result as { candidateCount: number }).candidateCount).toBeGreaterThanOrEqual(1);
    expect((rec?.result as { outputDir: string }).outputDir).toBe(join(cfg.sessionDir, "ui", "forensics-output"));

    // The carver creates the outputDir and writes fragment files into it.
    const outputDir = join(cfg.sessionDir, "ui", "forensics-output");
    const files = readdirSync(outputDir);
    expect(files.length).toBeGreaterThanOrEqual(1);
    const contents = files.map((f) => readFileSync(join(outputDir, f), "utf8"));
    expect(contents.some((c) => c.includes(ORACLE_12))).toBe(true);
  }, 30000);
});

describe("allowed-roots enforcement (both adapters)", () => {
  it("fails cleanly when an artifacts path is outside the roots", async () => {
    const outside = mkdtempSync(join(tmpdir(), "ui-scan-outside-"));
    const roots = mkdtempSync(join(tmpdir(), "ui-scan-roots-"));
    writeFileSync(join(outside, ".bash_history"), `ls\n# ${ORACLE_12}\n`);
    const { app, svc } = compose([roots]);
    const jobId = await startJob(app, "artifacts", { paths: [join(outside, ".bash_history")] });
    expect(await pollTerminal(svc, jobId)).toBe("failed");
    expect(svc.get(jobId)?.error).toContain("not under allowed roots");
    expect(svc.get(jobId)?.error).toContain(".bash_history");
  });

  it("fails cleanly when the forensics image is outside the roots", async () => {
    const outside = mkdtempSync(join(tmpdir(), "ui-scan-outside-"));
    const roots = mkdtempSync(join(tmpdir(), "ui-scan-roots-"));
    const { app, svc } = compose([roots]);
    const jobId = await startJob(app, "forensics", { image: join(outside, "image.bin") });
    expect(await pollTerminal(svc, jobId)).toBe("failed");
    expect(svc.get(jobId)?.error).toContain("not under allowed roots");
    expect(svc.get(jobId)?.error).toContain("image.bin");
  });
});
