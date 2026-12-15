# Throughput & Debt Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Make the tool use the machine it runs on — emit worker bundles so the guarded pools actually parallelize — pay down the key-forensics sync-repair limitation, and clear the parked polish queue, with a measured benchmark as proof.

**Architecture:** Per-worker esbuild entries with explicit outfiles emitted beside each production bundle (one engine rename kills the worker.js name collision); the benchmark drives the BUILT UI server's jobs API (structured counters, no CLI-output parsing); key-forensics repair engines convert to async with a shared yield helper + shouldCancel seam; polish items are mechanical one-liners to exact anchors.

**Tech Stack:** esbuild 0.27.x (new devDependency; already in the tree via tsup/vite), tsup (unchanged), node:worker_threads (existing pool code), vitest, React 18/Vite/Tailwind (client polish only).

**Spec:** `docs/superpowers/specs/2026-12-15-throughput-debt-design.md` (design options A/B/C, rationale, boundary rules).

## Global Constraints

- OFFLINE; no new RUNTIME dependencies (esbuild is dev-only).
- Additive src/ changes EXCEPT the sanctioned three: the seed-engine worker-path rename (one string), the async conversion of repairWif/repairXprv/runKeyForensics (CLI output byte-identical), and the yield-helper extraction (mechanical replacement of the three identical inline blocks).
- CLI behavior byte-identical otherwise; CLI never sees the new fields' effects (it passes no shouldCancel where it didn't before... exception: runKeyForensics becoming async — CLI awaits, same output).
- Root suite stays 368/3/1 (existing key-forensics tests get `await` adaptations — intent preserved, no assertion changes); ui:test 114/114 + additions; typecheck+build+ui:e2e green.
- Progress events carry COUNTS ONLY (never candidate strings) — unchanged rule.
- Trailing newlines (tail -c1); NodeNext .js imports in src; conventional commits; one commit per task.
- Baseline at plan start: main @ f8323fe (spec commit), branch feature/throughput-debt (created at execution).

## File Structure

```
src/utils/yield-loop.ts                 NEW — shared yieldToEventLoop() (T1)
src/crack/engine.ts                      MODIFY — use the helper (replace inline block ~:418-420)
src/brain-wallet/engine.ts                MODIFY — same (~:309)
src/seed-recover/passphrase-engine.ts     MODIFY — same (~:304)
src/seed-recover/engine.ts                 MODIFY — worker path "worker.js" → "seed-worker.js" (:182) (T2)
scripts/build-workers.mjs                 NEW — esbuild emission of 4 worker files per --outdir (T2)
scripts/bench-pool.ts                      NEW — measured scaling bench via built UI server (T3)
src/key-forensics/wif-repair.ts            MODIFY — async repairWif + shouldCancel + cancelled (T4)
src/key-forensics/xprv-repair.ts           MODIFY — async repairXprv + shouldCancel + cancelled (T4)
src/key-forensics/repair-engine.ts         MODIFY — export CANCEL_CHECK_EVERY = 10_000 (T4)
src/cli/commands/key-forensics.ts          MODIFY — async runKeyForensics + shouldCancel input field + await at CLI call site (T4)
ui/server/src/adapters/key-forensics.ts    MODIFY — pass ctx.shouldCancel; update NO-cancel comment (T4)
ui/client/src/components/JobDetailPanel.tsx MODIFY — CANCELLABLE_CAPABILITIES += key-forensics (:14) (T4)
ui/server/src/config.ts                    MODIFY — SYNC_TIMEOUT_MS NaN guard (:23-24 area) (T5)
ui/client/src/pages/KeyForensicsPage.tsx   MODIFY — seedHex-vs-mnemonic-family mutual-exclusion hint (T5)
ui/client/src/pages/IntakePage.tsx         MODIFY — confirm-checkbox accessible name (T5)
ui/client/src/components/JobProgress.tsx   MODIFY — per-field counter rendering, no zero base line (T5)
ui/client/src/api/sse.ts                   MODIFY — done-refetch .catch (T5)
ui/client/src/components/JobDetailPanel.tsx MODIFY — loading-error terminal state + clear job state on jobId change (T5)
ui/server/src/routes/fs.ts                 MODIFY — UTF-8 boundary trim before truncation decode (:49-60 area) (T5)
ui/client/src/lib/format.ts                 NEW — humanBytes extracted (T5)
ui/client/src/components/OutputDirBrowser.tsx MODIFY — import humanBytes (:6) (T5)
ui/client/src/pages/WipePage.tsx           MODIFY — import humanBytes (:8) (T5)
README.md / docs/OPERATOR.md                MODIFY — workers effective + key-forensics counters note (T6)
```

---

### Task 1: Shared yield helper (extract the triplicated block)

**Files:**
- Create: `src/utils/yield-loop.ts`
- Modify: `src/crack/engine.ts` (~:414-420), `src/brain-wallet/engine.ts` (~:305-309), `src/seed-recover/passphrase-engine.ts` (~:300-304)
- Test: existing root suite (behavior-identical refactor)

**Interfaces:**
- Produces: `export async function yieldToEventLoop(): Promise<void>` — one `setImmediate` turn.

- [ ] **Step 1: Create the helper**

```ts
// src/utils/yield-loop.ts
/**
 * Yield the event loop once so concurrent SSE/REST requests can be served
 * mid-run. Engines call this once per verified batch (crack/passphrase/brain)
 * and per enumeration chunk (key-forensics repair) so a long synchronous
 * workload never starves the server. The cost is one macrotask turn per
 * batch/chunk — negligible against batch workloads, and the reason live
 * counters stream instead of arriving in an end-of-run burst (M4 T7).
 */
export async function yieldToEventLoop(): Promise<void> {
  await new Promise<void>((resolve) => setImmediate(resolve));
}
```

- [ ] **Step 2: Replace the three inline blocks** — in each of the three engines, replace `await new Promise<void>((resolve) => setImmediate(resolve));` with `await yieldToEventLoop();` + the import. PRESERVE the existing explanatory comments (move the rationale into the import site's comment only if it would otherwise dangle — keep whatever explains WHY the yield exists; the helper's JSDoc now owns the general rationale).

- [ ] **Step 3: Gates** — `npm test` (368/3/1 — the crack-cancel and seed-recover-cancel tests are the behavior locks), `npx tsc --noEmit`, `npm run ui:test` (114/114), `npm run ui:e2e`.

- [ ] **Step 4: Commit** — `refactor(engines): extract shared yieldToEventLoop helper`

---

### Task 2: Worker emission — dist sibling files + the seed-engine rename

**Files:**
- Modify: `src/seed-recover/engine.ts:182` (the `join(dirname(fileURLToPath(import.meta.url)), "worker.js")` argument → `"seed-worker.js"` — ONLY that string; the existsSync guard, error message, and `new Worker` call are untouched)
- Create: `scripts/build-workers.mjs`
- Modify: `package.json` (scripts + esbuild devDep)

**Interfaces:**
- Produces: `npm run build` emits `dist/{worker.js, seed-worker.js, passphrase-worker.js, brain-wallet-worker.js}` beside `dist/index.js`; `npm run ui:build` emits the same four beside `ui/server/dist/index.js`. Engine guards then find their siblings → pools spawn from dist (workers > 1).

- [ ] **Step 1: The rename** — one string in `src/seed-recover/engine.ts:182`. Rationale: in single-file bundles the crack engine and seed engine would both resolve `./worker.js`; distinct output names remove the collision. Source-mode behavior is unchanged (no sibling `.js` exists in src either way — pools degrade to in-process exactly as today; root suite proves it).

- [ ] **Step 2: Write scripts/build-workers.mjs**

```js
#!/usr/bin/env node
// Emit the four worker sibling files each engine's existsSync guard expects,
// beside the given bundle directory. Each worker is a SELF-CONTAINED esbuild
// bundle (its verification core + deps inlined) — worker threads load it as
// ESM; the modules' existing top-level parentPort wiring activates on load.
// Usage: node scripts/build-workers.mjs --outdir <dir>
import { build } from "esbuild";

const flagIndex = process.argv.indexOf("--outdir");
const outdir = flagIndex !== -1 ? process.argv[flagIndex + 1] : undefined;
if (outdir === undefined) {
  console.error("usage: build-workers.mjs --outdir <dir>");
  process.exit(1);
}

const WORKERS = [
  ["src/crack/worker.ts", "worker.js"],
  ["src/seed-recover/worker.ts", "seed-worker.js"],
  ["src/seed-recover/passphrase-worker.ts", "passphrase-worker.js"],
  ["src/brain-wallet/brain-wallet-worker.ts", "brain-wallet-worker.js"],
];

for (const [entry, outfile] of WORKERS) {
  await build({
    entryPoints: [entry],
    outfile: `${outdir}/${outfile}`,
    bundle: true,
    platform: "node",
    format: "esm",
    target: "node20",
    logLevel: "warning",
  });
}
console.log(`built ${WORKERS.length} worker bundles into ${outdir}`);
```

- [ ] **Step 3: Wire the build + devDep**

Run: `npm install --save-dev esbuild` (0.27.x already hoisted; this declares it).

`package.json` scripts:
- `"build": "tsup && node scripts/build-workers.mjs --outdir dist"`
- `"ui:build": "tsup --config ui/server/tsup.config.ts && node scripts/build-workers.mjs --outdir ui/server/dist && vite build --config ui/client/vite.config.ts"`

(Root tsup runs FIRST — `clean: true` wipes dist before the workers are appended. UI server tsup has `clean: false`; the worker step appends either way.)

- [ ] **Step 4: Verify emission + a real dist spawn smoke**

Run: `npm run build && npm run ui:build`, then assert all eight files exist:
`ls dist/worker.js dist/seed-worker.js dist/passphrase-worker.js dist/brain-wallet-worker.js ui/server/dist/worker.js ui/server/dist/seed-worker.js ui/server/dist/passphrase-worker.js ui/server/dist/brain-wallet-worker.js`

Smoke that a pool ACTUALLY spawns from dist: generate a throwaway profile (a node -e or small tsx snippet writing `{...}` with ~20_000 non-matching `direct_guesses` shaped like tests/fixtures profiles — read tests/unit/profile-factory.ts or the PasswordProfile type for the exact shape), then time `node dist/index.js crack tests/fixtures/keplr/test-vault.json <profile> -w 1` vs `-w 4` (add `--gpu false`-equivalent flag if present... the CLI has `--no-gpu`): expect the `-w 4` run to be visibly faster (rough evidence only — Task 3 measures properly). If `-w 4` shows NO speedup, the pool still isn't spawning — debug before proceeding (check the worker files load: `node -e "import('./dist/worker.js')"` from the repo root should not throw).

- [ ] **Step 5: Gates** — `npm test` (368/3/1), `npm run ui:test` (114/114), `npm run ui:typecheck`, `npm run ui:e2e`.

- [ ] **Step 6: Commit** — `feat(build): emit worker sibling files — guarded pools now spawn from dist`

---
### Task 3: Measured scaling benchmark (goal proofs #1-runtime + #2)

**Files:**
- Create: `scripts/bench-pool.ts`
- Modify: `package.json` (script `bench:pool`)

**Interfaces:**
- Consumes: the built UI server (Task 2 emission), the crack adapter's `workers` param (ui/server/src/adapters/crack.ts schema line 15, forwarded at :80), keplr fixture vault.
- Produces: `npm run bench:pool` → printed cand/s table for workers=1 vs workers=cpus + ratio; exit 0 when ratio ≥ 4 (or exit 1 WITH the honest numbers printed); the numbers land in the task report.

- [ ] **Step 1: Write scripts/bench-pool.ts** — full flow:

```ts
/**
 * Pool-scaling benchmark (goal proof #2). Drives the BUILT UI server's jobs
 * API — structured counters, no CLI-output parsing. Measures a real crack
 * run exhaustively (no match) at workers=1 vs workers=cpus and prints the
 * measured throughput ratio. Prereq: npm run ui:build (workers must exist
 * in ui/server/dist — pools only spawn from a build).
 */
import { spawn, type ChildProcess } from "node:child_process";
import { cpus } from "node:os";
import { mkdtempSync, copyFileSync, writeFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

const PORT = 4398;
const GUESS_COUNT = 50_000;

async function main(): Promise<void> {
  const dir = mkdtempSync(join(tmpdir(), "bench-pool-"));
  // Separate wallet-file copies per run: the engine's checkpoint guard keys on
  // (walletFile, profileFile) — a shared vault would make run 2 RESUME run 1.
  const vault1 = join(dir, "vault-1.json");
  const vault2 = join(dir, "vault-2.json");
  copyFileSync("tests/fixtures/keplr/test-vault.json", vault1);
  copyFileSync("tests/fixtures/keplr/test-vault.json", vault2);
  // Exhaustive NON-matching profile: the fixture password is never among the
  // guesses, so every run exhausts the space deterministically.
  const profileFile = join(dir, "exhaust-profile.json");
  writeFileSync(profileFile, JSON.stringify(buildExhaustProfile(GUESS_COUNT), null, 2));
  // Validate the profile against the repo's real loader before measuring.

  const server = spawn("node", ["ui/server/dist/index.js"], {
    env: { ...process.env, UI_PORT: String(PORT), UI_SESSION_DIR: dir },
    stdio: ["ignore", "pipe", "pipe"],
  });
  // wait for /api/health (up to 20s), then:
  // runOnce(walletFile, workers): POST /api/jobs {capability:"crack",
  //   params:{walletFile, profileFile, gpu:false, workers}} → poll GET
  //   /api/jobs/:id until terminal → return {tested: summary.candidatesTested,
  //   ms: summary.elapsedMs} → throughput = tested/(ms/1000).
  // Sequence: runOnce(vault1, 1), runOnce(vault2, cpus().length).
  // Print: single-core cand/s, multi-core cand/s, RATIO.
  // Exit 0 iff ratio >= 4; exit 1 otherwise — BUT always print both numbers
  // and the ratio first (the goal forbids faking; a low ratio is reported,
  // not hidden). Kill the server; rm the temp dir.
}
```

`buildExhaustProfile(n)`: produce a PasswordProfile whose ONLY candidates are `n` unique non-matching direct guesses — READ the PasswordProfile type (src/types/profile.ts or wherever the loader validates) and the test profile factory pattern, and construct the minimal valid object with `direct_guesses: Array.from({length: n}, (_, i) => \`Bench_${i}_no_match\`)` and empty/neutral other sections. Validate by importing the repo's profile loader and parsing the generated JSON (throw at bench startup if invalid — fail loud, not mid-run).

- [ ] **Step 2: Add the script** — `"bench:pool": "tsx scripts/bench-pool.ts"` in package.json.

- [ ] **Step 3: Run it** — `npm run ui:build && npm run bench:pool` (or `npm run build` if the bench later targets the CLI — it targets the UI server). Expected: single-core ~2-4k cand/s (Keplr PBKDF2-4000), multi-core 8-16× that, ratio ≥ 4 → exit 0. Record BOTH numbers + ratio in the report verbatim. If the ratio is below 4: investigate once (worker spawn errors? batch overhead? checkpoint interference?) — if the number is honest, report it with the diagnosis; do NOT fudge the fixture to force a pass.

- [ ] **Step 4: Gates** — `npm test`, `npm run ui:test` (unchanged counts), typecheck, e2e (bench is standalone; nothing else moves).

- [ ] **Step 5: Commit** — `bench: measured pool scaling via the built UI server`

---

### Task 4: Key-forensics async repair — live counters + cancellation (goal proof #3)

**Files:**
- Modify: `src/key-forensics/repair-engine.ts` (export `CANCEL_CHECK_EVERY = 10_000`), `src/key-forensics/wif-repair.ts`, `src/key-forensics/xprv-repair.ts`, `src/cli/commands/key-forensics.ts`, `ui/server/src/adapters/key-forensics.ts`, `ui/client/src/components/JobDetailPanel.tsx:14`
- Test: `tests/unit/key-forensics.test.ts` (await adaptations + new cancel test), `ui/server/src/adapters/seams.test.ts` or a new `ui/server/src/adapters/key-forensics-live.test.ts`

**Interfaces:**
- Consumes: `yieldToEventLoop` (Task 1).
- Produces:
  - `WifRepairOptions.shouldCancel?: () => boolean`; `WifRepairResult.cancelled?: boolean`; `repairWif(input: string, opts?): Promise<WifRepairResult>`.
  - `XprvRepairOptions.shouldCancel?`; `XprvRepairResult.cancelled?`; `repairXprv(...): Promise<...>`.
  - `KeyForensicsInput.shouldCancel?: () => boolean`; `KeyForensicsResult.cancelled?: boolean`; `runKeyForensics(input): Promise<KeyForensicsResult>`.
  - Adapter: passes `shouldCancel: ctx.shouldCancel`; outcome mapping gains `result.cancelled → status "cancelled"` (before the ok→found mapping); the "NO cancel seam" comments updated.
  - `CANCELLABLE_CAPABILITIES = new Set(["crack", "seed-recover", "key-forensics"])`.

- [ ] **Step 1: repair-engine.ts** — add `export const CANCEL_CHECK_EVERY = 10_000;` next to PROGRESS_EVERY with a one-line comment (cancel-check granularity: responsive cancellation without per-candidate overhead). `enumerateCandidates` stays a sync generator (pure).

- [ ] **Step 2: wif-repair.ts async conversion** — `repairWif` becomes `async`; add `shouldCancel?` to WifRepairOptions and `cancelled?: boolean` to WifRepairResult; declare `let cancelled = false;` beside `examined`; at the TOP of the consumption loop body insert:

```ts
    if (examined % CANCEL_CHECK_EVERY === 0) {
      if (opts.shouldCancel?.() === true) {
        cancelled = true;
        break;
      }
      await yieldToEventLoop();
    }
```

(before `examined++`; the first iteration fires the check at examined=0 — one harmless yield). The cancellation break path returns the normal result shape with `cancelled: true` and whatever `examined`/`candidates` were accumulated (found:false). All existing returns/fields unchanged. xprv-repair.ts mirrors exactly (its own option/result types, same loop shape — READ its loop first; it differs in the hex/extended-key filtering).

- [ ] **Step 3: key-forensics.ts** — `KeyForensicsInput` gains `shouldCancel?: () => boolean`; `runKeyForensics` becomes `async` returning `Promise<KeyForensicsResult>`; `KeyForensicsResult` gains `cancelled?: boolean`; the repair branches `await repairWif/repairXprv(...)` passing `shouldCancel: input.shouldCancel` and propagate `cancelled` into the result; the CLI action call site (~:465) awaits (follow the repo's async-action pattern from M2 Task 1's handler shape). CLI OUTPUT byte-identical (same messages, same order — the verbose progress line now interleaves with async yields but remains the only onProgress sink for the CLI).

- [ ] **Step 4: Root test adaptations + new cancel test** — grep tests/unit/key-forensics.test.ts for `repairWif(`/`repairXprv(`/`runKeyForensics(` call sites → add `await` (assertions unchanged). New test: `repairWif` on the 1-mask damaged WIF with `shouldCancel: () => true` → `result.cancelled === true`, `found`/recovery absent, `examined < CANCEL_CHECK_EVERY` (stops immediately). Existing tests unchanged otherwise — the 4-mask test keeps its explicit timeout (async yields don't change its ~10s runtime materially).

- [ ] **Step 5: Adapter + panel** — key-forensics adapter: pass `shouldCancel: ctx.shouldCancel` into runKeyForensics; map `result.cancelled === true → outcome {status: "cancelled", summary: {found:false, note:"cancelled", message?}}`; update the :46-50 comment block. JobDetailPanel.tsx:14: add "key-forensics" to CANCELLABLE_CAPABILITIES.

- [ ] **Step 6: UI tests** — new `ui/server/src/adapters/key-forensics-live.test.ts`: (a) LIVE COUNTERS: a wif-repair job using the 4-mask precomputed WIF from the M4 seam test (reuse its fixture constants — the one with enumeration index 1,177,750) → subscribe SSE BEFORE start → assert ≥1 `progress` event with `examined >= 1_000_000` arrives while the job is still running (assert before terminal), job eventually terminal. (b) CANCEL: same fixture, POST cancel after the first progress event → job terminal status "cancelled" quickly (poll < 30s). Explicit test timeouts (60-90s) matching the M4 seam-test precedent.

- [ ] **Step 7: Gates** — `npm test` (368/3/1 + the new cancel test = 369/3/1), `npm run ui:test` (114 + new), typecheck, build, e2e.

- [ ] **Step 8: Commit** — `feat(key-forensics): async repair — live SSE counters + cancellable jobs`

---

### Task 5: Polish queue (goal proof #5)

**Files/fixes (exact anchors from the final reviews):**

1. `ui/server/src/config.ts:23-24` — SYNC_TIMEOUT_MS NaN guard: parse env with `Number()`, accept only when `Number.isFinite(v) && v > 0`, else `DEFAULT_SYNC_TIMEOUT_MS`; mirror the file's existing precedence pattern (overrides ?? env ?? default).
2. `ui/client/src/pages/KeyForensicsPage.tsx` — bip85 mutual-exclusion hint: when `seedHex` non-empty AND (`mnemonic` OR `mnemonicFile` non-empty) → inline warning + disable submit (the CLI hard-fails "not both"; prevent it client-side). Note: mnemonic+mnemonicFile together is FINE (resolver direct-wins) — only the seedHex-vs-mnemonic-family pair collides.
3. `ui/client/src/pages/IntakePage.tsx` — confirm branch: one wrapping `<label>` around the checkbox, no separate htmlFor naming the same control (accessible-name concatenation fixed).
4. `ui/client/src/components/JobProgress.tsx` — per-field rendering: render each counter span only when its field is defined; remove the unconditional zero base line; render "waiting for progress…" only when NO counters are present. (Crack jobs show candidatesTested only; seed-recover keeps examined/valid/verified.)
5. `ui/client/src/api/sse.ts` — done-refetch: add `.catch(() => {})` so a failed refetch never becomes an unhandled rejection; the panel's live.status (from the done event) still drives the terminal UI.
6. `ui/client/src/components/JobDetailPanel.tsx` — (a) getJob failure → terminal error state (render the error card instead of indefinite "loading job…"); (b) clear job state (setJob(null) + secrets + error) at effect start on jobId change (no previous-job flash).
7. `ui/server/src/routes/fs.ts:49-60` — UTF-8 truncation boundary: after `const len = Math.min(stat.size, MAX_TEXT_BYTES)`, back the decode offset off continuation bytes (`while (off > 0 && off < len && (buf[off] & 0xC0) === 0x80) off--;` — adapt to the actual variable names in the fd-read path) before `.toString("utf8")` so no U+FFFD at the boundary.
8. `ui/client/src/lib/format.ts` — NEW: extract `humanBytes` verbatim from OutputDirBrowser.tsx:6; import in OutputDirBrowser + WipePage (delete both local copies).

- [ ] **Steps:** one commit: `fix(ui): polish queue — timeouts guard, hints, a11y name, counter rendering, sse catch, panel states, utf8 boundary, format util`. Gates: all five + ui:test unchanged (114 + T4's additions) + root unchanged (369/3/1 from T4). Add a ui test for #7's boundary (a fixture file with a multibyte char straddling the cap → content decodes clean, truncated true) if cheap; otherwise note the manual verification in the report.

---

### Task 6: Docs + final verification

**Files:**
- Modify: `README.md` (Operator UI section), `docs/OPERATOR.md` (recovery suite section)

**Steps:**
- [ ] **Step 1:** README — note that `--workers` / the UI `workers` param now take effect in production builds (worker sibling files emitted; source/test mode stays single-process by design). OPERATOR.md — key-forensics repair modes now stream live `examined` counters and are cancellable; update any "no cancel" statements for that capability.
- [ ] **Step 2:** Final gates at HEAD — root (369/3/1), ui:test (114+T4), typecheck, build, e2e; re-run `npm run bench:pool` once on the final code and record the numbers in the task report (the committed proof).
- [ ] **Step 3:** Commit — `docs: throughput notes — workers effective, key-forensics counters live`.

---

## Milestone exit criteria

- [ ] `npm run build` + `npm run ui:build` emit the four worker files per bundle; a dist-level run shows real pool activity (Task 2 smoke + Task 3 bench)
- [ ] `npm run bench:pool` prints measured cand/s for workers=1 vs N with ratio ≥ 4 (or honest numbers + diagnosis)
- [ ] Key-forensics repair jobs stream live `examined` SSE counters and cancel (ui tests)
- [ ] All five gates green; root suite 369/3/1 (368 + the new cancel test)
- [ ] Every polish-queue item fixed or ruled-deferred in the ledger
- [ ] GOAL-LEVEL: the five goal proofs of the operator-UI goal remain true (root green; typecheck+build; E2E+walkthrough; hygiene greps; 14-command parity)

## Execution handoff

Subagent-driven development: fresh implementer per task, task review after each, briefs from this plan. Sequential T1→T6 (T3 needs T2's emission; T4 uses T1's helper; T6 last).

Deferred (unchanged, recorded in the spec): symlink realpath; artifacts/forensics scanner progress seams; sealed-credential reports; Phantom/Monero; Playwright; the dead `handle !== undefined` guard; checkpoint-resume gotcha.
