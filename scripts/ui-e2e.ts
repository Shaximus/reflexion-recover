/**
 * Scripted E2E for the operator UI platform (M1).
 * Boots the server (tsx, ephemeral port), runs a real seed-recover job against
 * the oracle fixture, asserts SSE progress streaming + found result + reveal,
 * then greps every durable surface for secret leakage.
 */
import { spawn } from "node:child_process";
import { randomBytes } from "node:crypto";
import { mkdtempSync, readFileSync, readdirSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

const ORACLE = "fortune balcony kiss bottom dream obey repair legal actress hurdle offer dry".split(" ");
const ORACLE_COSMOS = "cosmos1nptjyl3hlhnkm786cm98q5rcgje9c7xmjmd456";
// UI_E2E_PORT lets a run avoid a port something else already holds (a stale server would answer /api/health).
const PORT = Number(process.env.UI_E2E_PORT ?? 4399);
// Every /api route needs the token now; this run owns the server it starts, so it picks one.
const TOKEN = randomBytes(16).toString("hex");
const AUTH = { Authorization: `Bearer ${TOKEN}` };
const BASE = `http://127.0.0.1:${PORT}`;

function assert(cond: boolean, label: string): void {
  if (!cond) throw new Error(`E2E FAIL: ${label}`);
  console.log(`  ok: ${label}`);
}

async function waitHealth(timeoutMs = 20000): Promise<void> {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    try {
      const res = await fetch(`${BASE}/api/health`);
      if (res.ok) return;
    } catch { /* not up yet */ }
    await new Promise((r) => setTimeout(r, 200));
  }
  throw new Error("E2E FAIL: server never became healthy");
}

async function main(): Promise<void> {
  const sessionDir = mkdtempSync(join(tmpdir(), "ui-e2e-"));
  const child = spawn("npx", ["tsx", "ui/server/src/index.ts"], {
    env: { ...process.env, UI_PORT: String(PORT), UI_SESSION_DIR: sessionDir, UI_TOKEN: TOKEN },
    stdio: ["ignore", "pipe", "pipe"],
    detached: true,
  });
  let serverLog = "";
  child.stdout?.on("data", (d: Buffer) => { serverLog += d.toString(); });
  child.stderr?.on("data", (d: Buffer) => { serverLog += d.toString(); });

  try {
    await waitHealth();
    console.log("server healthy; starting seed-recover job");

    // Auth is always on: the API must refuse a caller that has no token, on loopback too.
    assert((await fetch(`${BASE}/api/jobs`)).status === 401, "API refuses a request without the token (401)");

    // Start the job first, then subscribe to SSE: the broadcaster replays
    // buffered history to late subscribers, so no frame can be missed.
    const startRes = await fetch(`${BASE}/api/jobs`, {
      method: "POST",
      headers: { "Content-Type": "application/json", ...AUTH },
      body: JSON.stringify({
        capability: "seed-recover",
        params: {
          phrase: ORACLE.map((w, i) => (i === 1 ? "?" : w)).join(" "),
          knownAddress: ORACLE_COSMOS,
          coin: "cosmos",
        },
      }),
    });
    assert(startRes.status === 202, "POST /api/jobs → 202");
    const { job } = (await startRes.json()) as { job: { jobId: string } };

    const eventsRes = await fetch(`${BASE}/api/jobs/${job.jobId}/events`, { headers: AUTH });
    assert(eventsRes.ok, "SSE endpoint reachable");
    const reader = eventsRes.body?.getReader();
    assert(reader !== undefined, "SSE body stream present");

    const decoder = new TextDecoder();
    let sseRaw = "";   // every byte received — used for the hygiene greps below
    let pending = "";  // incomplete-frame buffer
    let progressEvents = 0;
    let doneStatus: string | null = null;
    const deadline = Date.now() + 120_000;
    while (doneStatus === null && Date.now() < deadline) {
      const { value, done } = await reader!.read();
      if (done) break;
      const chunk = decoder.decode(value, { stream: true });
      sseRaw += chunk;
      pending += chunk;
      let boundary: number;
      while ((boundary = pending.indexOf("\n\n")) !== -1) {
        const frame = pending.slice(0, boundary);
        pending = pending.slice(boundary + 2);
        const mEvent = /^event: (.+)$/m.exec(frame);
        if (mEvent?.[1] === "progress") progressEvents++;
        if (mEvent?.[1] === "done") {
          const mData = /^data: (.+)$/m.exec(frame);
          doneStatus = mData !== null ? (JSON.parse(mData[1]!) as { status: string }).status : null;
        }
      }
      if (doneStatus !== null) break;
    }
    assert(doneStatus === "found", `job reached found (got ${String(doneStatus)})`);
    assert(progressEvents >= 1, `SSE progress events streamed (${progressEvents})`);

    const secretsRes = await fetch(`${BASE}/api/jobs/${job.jobId}/secrets`, { headers: AUTH });
    const secrets = (await secretsRes.json()) as { secrets: { name: string; value: string }[] };
    assert(secretsRes.status === 200 && secrets.secrets[0]?.name === "mnemonic", "reveal returns the mnemonic");
    assert(secrets.secrets[0]?.value === ORACLE.join(" "), "revealed mnemonic equals the oracle");

    // Hygiene greps: no oracle word in ANY durable surface or stream.
    const registryDir = join(sessionDir, "ui", "jobs");
    const registryText = readdirSync(registryDir).map((f) => readFileSync(join(registryDir, f), "utf8")).join("\n");
    const ORACLE_TOKEN = /fortune|balcony|hurdle/;
    assert(!ORACLE_TOKEN.test(registryText), "registry files contain no oracle words");
    assert(!ORACLE_TOKEN.test(serverLog), "server log contains no oracle words");
    assert(!ORACLE_TOKEN.test(sseRaw), "SSE stream contains no oracle words");

    console.log("E2E PASS — seed-recover vertical slice verified end to end");
  } finally {
    // tsx spawns a grandchild server that inherits the stdout pipes; killing
    // only the direct child would leave the pipes (and this process) alive, so
    // take down the whole process group and stop waiting on it.
    try { process.kill(-child.pid!, "SIGTERM"); } catch { child.kill("SIGTERM"); }
    child.unref();
  }
}

main().catch((err) => { console.error(err instanceof Error ? err.message : err); process.exit(1); });
