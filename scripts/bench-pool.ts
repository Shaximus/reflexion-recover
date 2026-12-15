/**
 * Pool-scaling benchmark (goal proof #2). Drives the BUILT UI server's jobs
 * API — structured counters, no CLI-output parsing. Measures a real crack
 * run exhaustively (no match) at workers=1 vs workers=cpus and prints the
 * measured throughput ratio. Prereq: npm run ui:build (workers must exist
 * in ui/server/dist — pools only spawn from a build).
 *
 * Run from the repo root: npm run bench:pool
 */
import { spawn } from "node:child_process";
import { cpus, tmpdir } from "node:os";
import { copyFileSync, existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import type { JobRecord } from "../ui/server/src/types.js";
import type { PasswordProfile } from "../src/types/profile.js";

const PORT = 4398;
const GUESS_COUNT = 50_000;
const RATIO_GATE = 4;
const HEALTH_TIMEOUT_MS = 20_000;
const POLL_MS = 150;
const JOB_DEADLINE_MS = 180_000;
const TERMINAL = new Set(["found", "not-found", "failed", "cancelled", "interrupted"]);
const BASE = `http://127.0.0.1:${PORT}`;

/** Exhaustive NON-matching profile: only n unique direct guesses (the fixture
 *  vault's password Keplr_T3st_2024 is never among them), all other sections
 *  empty/neutral so the generator yields exactly the guesses (+ keyboard walks). */
function buildExhaustProfile(n: number): PasswordProfile {
  return {
    sessionId: "bench-pool",
    createdAt: new Date(0).toISOString(),
    clientAlias: "bench",
    tokens: { names: [], numbers: [], words: [], phrases: [], known_passwords: [] },
    mutations: {
      leet_speak: false,
      leet_map: {},
      capitalization: "unknown",
      delimiters: [],
      appended_numbers: [],
      prepended_numbers: [],
    },
    constraints: {
      min_length: null,
      max_length: null,
      estimated_creation_date: null,
      known_failed_attempts: [],
      partial_recall: null,
    },
    direct_guesses: Array.from({ length: n }, (_, i) => `Bench_${i}_no_match`),
    estimated_candidates: 0,
  };
}

/**
 * Validate the generated profile through the repo's real load path. The crack
 * engine's loadProfile (src/crack/engine.ts) is readFileSync + JSON.parse +
 * cast — no runtime schema — so shape errors must fail loudly HERE, before
 * any measurement starts, not mid-run.
 */
function validateProfileFile(file: string): void {
  const parsed = JSON.parse(readFileSync(file, "utf8")) as PasswordProfile;
  const fail = (what: string): never => {
    throw new Error(`bench:pool: exhaust profile failed shape validation: ${what}`);
  };
  const isStrArray = (v: unknown): v is string[] => Array.isArray(v) && v.every((x) => typeof x === "string");
  if (!isStrArray(parsed.direct_guesses) || parsed.direct_guesses.length !== GUESS_COUNT) {
    fail(`direct_guesses must be string[] of length ${GUESS_COUNT}`);
  }
  const t = parsed.tokens;
  if (!t || ![t.names, t.numbers, t.words, t.phrases, t.known_passwords].every(isStrArray)) fail("tokens sections");
  const m = parsed.mutations;
  if (!m || typeof m.leet_speak !== "boolean" || !isStrArray(m.delimiters)) fail("mutations section");
  const c = parsed.constraints;
  if (!c || !isStrArray(c.known_failed_attempts)) fail("constraints section");
}

interface RunResult {
  tested: number;
  ms: number;
  rate: number;
}

async function runOnce(walletFile: string, profileFile: string, workers: number): Promise<RunResult> {
  const start = await fetch(`${BASE}/api/jobs`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ capability: "crack", params: { walletFile, profileFile, gpu: false, workers } }),
  });
  if (!start.ok) throw new Error(`job start failed: HTTP ${start.status}: ${await start.text()}`);
  const { job } = (await start.json()) as { job: { jobId: string } };

  const deadline = Date.now() + JOB_DEADLINE_MS;
  let rec: JobRecord;
  for (;;) {
    const res = await fetch(`${BASE}/api/jobs/${job.jobId}`);
    rec = ((await res.json()) as { job: JobRecord }).job;
    if (TERMINAL.has(rec.status)) break;
    if (Date.now() > deadline) throw new Error(`job ${job.jobId} still "${rec.status}" after ${JOB_DEADLINE_MS} ms`);
    await new Promise((r) => setTimeout(r, POLL_MS));
  }
  if (rec.status !== "not-found") {
    throw new Error(`exhaust profile must end not-found, got "${rec.status}"${rec.error ? `: ${rec.error}` : ""}`);
  }
  const { candidatesTested: tested, elapsedMs: ms } = rec.result ?? {};
  if (typeof tested !== "number" || typeof ms !== "number" || ms <= 0) {
    throw new Error(`job summary missing counters: ${JSON.stringify(rec.result)}`);
  }
  return { tested, ms, rate: tested / (ms / 1000) };
}

async function waitForHealth(): Promise<void> {
  const deadline = Date.now() + HEALTH_TIMEOUT_MS;
  for (;;) {
    try {
      if ((await fetch(`${BASE}/api/health`)).ok) return;
    } catch {
      // server not up yet
    }
    if (Date.now() > deadline) throw new Error(`UI server not healthy within ${HEALTH_TIMEOUT_MS} ms`);
    await new Promise((r) => setTimeout(r, 200));
  }
}

const fmt = (n: number): string => Math.round(n).toLocaleString("en-US");

async function main(): Promise<number> {
  for (const f of ["ui/server/dist/index.js", "ui/server/dist/worker.js"]) {
    if (!existsSync(f)) {
      console.error(`bench:pool: missing ${f} — run npm run ui:build first (pools only spawn from a build).`);
      return 1;
    }
  }

  const dir = mkdtempSync(join(tmpdir(), "bench-pool-"));
  // Separate wallet-file copies per run: the engine's checkpoint guard keys on
  // (walletFile, profileFile) — a shared vault would make run 2 RESUME run 1.
  const vault1 = join(dir, "vault-1.json");
  const vault2 = join(dir, "vault-2.json");
  copyFileSync("tests/fixtures/keplr/test-vault.json", vault1);
  copyFileSync("tests/fixtures/keplr/test-vault.json", vault2);
  const profileFile = join(dir, "exhaust-profile.json");
  writeFileSync(profileFile, JSON.stringify(buildExhaustProfile(GUESS_COUNT), null, 2));
  validateProfileFile(profileFile);

  const server = spawn("node", ["ui/server/dist/index.js"], {
    env: { ...process.env, UI_PORT: String(PORT), UI_SESSION_DIR: dir },
    stdio: ["ignore", "pipe", "pipe"],
  });
  let serverLog = "";
  const tail = (buf: Buffer): void => {
    serverLog = (serverLog + buf.toString()).slice(-4000);
  };
  server.stdout?.on("data", tail);
  server.stderr?.on("data", tail);

  try {
    await waitForHealth();
    const multi = cpus().length;
    console.log(`bench:pool — pool scaling via the built UI server (capability=crack, Keplr PBKDF2-4000, gpu=false)`);
    console.log(`exhaust profile: ${GUESS_COUNT} unique non-matching direct guesses — deterministic full exhaust, no match`);
    console.log("");
    const single = await runOnce(vault1, profileFile, 1);
    const par = await runOnce(vault2, profileFile, multi);
    console.log(`workers=1     : ${single.tested.toLocaleString("en-US")} candidates in ${single.ms} ms -> ${fmt(single.rate)} cand/s`);
    console.log(`workers=${multi}    : ${par.tested.toLocaleString("en-US")} candidates in ${par.ms} ms -> ${fmt(par.rate)} cand/s`);
    const ratio = par.rate / single.rate;
    console.log(`RATIO          : ${ratio.toFixed(2)}x (${multi} workers vs 1)`);
    if (ratio >= RATIO_GATE) {
      console.log(`PASS: measured scaling ${ratio.toFixed(2)}x >= ${RATIO_GATE}x gate`);
      return 0;
    }
    console.log(`FAIL: measured scaling ${ratio.toFixed(2)}x < ${RATIO_GATE}x gate. Diagnosis hints:`);
    console.log(`  - worker spawn errors? pool degrades silently to in-process verification — check server stderr tail below.`);
    console.log(`  - batch overhead? at ${GUESS_COUNT.toLocaleString("en-US")} candidates the per-batch partition cost may dominate.`);
    console.log(`  - checkpoint interference? runs use separate vault copies (vault-1/vault-2) — a shared vault would resume run 1.`);
    if (serverLog) console.log(`server log tail:\n${serverLog}`);
    return 1;
  } finally {
    server.kill();
    rmSync(dir, { recursive: true, force: true });
  }
}

main().then(
  (code) => process.exit(code),
  (err) => {
    console.error(`bench:pool: ${err instanceof Error ? err.message : String(err)}`);
    process.exit(1);
  }
);
