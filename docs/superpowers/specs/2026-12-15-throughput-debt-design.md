# Throughput & Debt — design spec

**Date:** 2026-12-15
**Status:** drafted under auto-mode goal (decisions documented; Shax can interject)
**Goal:** reflexion-recover: Throughput & Debt (objective text in the active goal)

---

## 1. Problem statement

Three related deficits, all discovered during milestone reviews and verified in code:

1. **The guarded worker pools have never run.** Every pool (crack `src/crack/engine.ts:104-116`, seed-recover `src/seed-recover/engine.ts:182-192`, passphrase `src/seed-recover/passphrase-engine.ts:144-154`, brain-wallet `src/brain-wallet/engine.ts:165-175`) resolves a sibling `worker.js`-style file next to the importing module and degrades to in-process when it's absent. In the SOURCE tree that sibling never exists (sources are `.ts`); in the production bundles (tsup single-file `dist/index.js`, `ui/server/dist/index.js`) it never exists either. The `--workers` CLI flag and the UI `workers` param have therefore never done anything. The M4 yield fix (setImmediate per batch) kept SSE alive but runs are single-core: ~2.9k cand/s on the Keplr fixture instead of ~16× that.
2. **The name collision:** the crack engine and the seed-recover engine BOTH resolve a sibling named `worker.js` (from `src/crack/worker.ts` and `src/seed-recover/worker.ts` respectively). In a single-file bundle both engines are inlined, so one emitted `worker.js` cannot serve two different cores.
3. **Key-forensics repair modes block the event loop:** `repairWif`/`repairXprv` are synchronous (`src/key-forensics/wif-repair.ts:140`, sync generator consumption at `:185`) — no setImmediate seam exists, so their M4 progress counters can only fire as an end-of-repair burst, and repair jobs cannot be cancelled.

Plus the parked polish queue from the milestone ledgers (Section 6).

## 2. Design: worker emission (fixes 1 + 2)

### Approach options considered

- **A. Per-worker esbuild entries with explicit outfiles + one engine rename (RECOMMENDED).** Keep each worker bundle single-purpose: the build emits four sibling worker files per bundle with exact filenames (`worker.js` = crack core, `seed-worker.js` = seed core, `passphrase-worker.js`, `brain-wallet-worker.js`), each self-contained (`esbuild --bundle`, deps inlined). The ONLY src change: `src/seed-recover/engine.ts:182` resolves `seed-worker.js` instead of `worker.js` (one string; kills the collision). Worker modules themselves are untouched — their existing top-level wiring (`if (parentPort !== null && data !== undefined)`) activates correctly when the emitted file is loaded as a Worker.
- **B. Dispatcher worker.js with kind routing.** One emitted `worker.js` statically imports both cores and routes on `workerData.kind`. Requires: kind plumbing in all four engines' spawn calls + guarded-wiring refactor in the two worker modules. More moving parts, no upside over A. Rejected.
- **C. Directory-mirroring bundles** (abandon single-file bundles; esbuild preserves entry structure). Breaks the "single self-contained CLI binary" design (guide §3) and changes every runtime path assumption. Rejected.

### Why A is sound

- esbuild 0.27.7 is already in the tree (via tsup/vite); declared as a devDependency for honesty. Each worker entry bundles its own core + deps (bip39/bitcoinjs/@cosmjs for seed; plugin registry for crack) — worker files are multi-MB, but that's disk, not runtime duplication beyond one copy per spawned worker thread (128GB host, fine).
- The engine's `existsSync` guards stay as-is: SOURCE mode (tsx, tests) still degrades to in-process exactly as today (root suite untouched); dist builds get real pools. The guards' false-negative safety (crash → `{found:false}`, never a silent pass) is unchanged.
- Emitted worker files are build artifacts, gitignored (dist/ already ignored).

### Build changes

- New `scripts/build-workers.mjs`: parameterized esbuild run (`--outdir <dir>`) emitting the four worker entries from src into that dir with exact basenames.
- `package.json`: `"build": "tsup && node scripts/build-workers.mjs --outdir dist"`; UI server build extended likewise for `--outdir ui/server/dist` (the `ui:build` script chains: server tsup → workers → vite build).
- `esbuild` added as devDependency.

### Verification (goal proof #1)

- `npm run build` + `npm run ui:build` emit the four files beside each bundle (assertions in a build-check script or the dist-pool test below).
- DIST-LEVEL POOL TEST: a test/script that boots the built artifacts and proves real worker activity with workers > 1 — e.g. run the crack engine from a dist-importable harness or spawn the CLI with `-w 4` on a slow fixture and assert wall-time scaling vs `-w 1` (the benchmark, below, doubles as this proof), plus a cheap structural check that the pool constructor no longer throws its "worker script not found" path when run from dist.

## 3. Design: benchmark (goal proof #2)

New `scripts/bench-pool.ts` (tsx-run): drives the BUILT UI server (no CLI-output parsing):
1. Build first (`npm run ui:build`).
2. Boot `node ui/server/dist/index.js` with `UI_PORT` ephemeral + temp `UI_SESSION_DIR`.
3. Standard fixture: keplr test-vault + a committed exhaustive non-matching profile (new fixture, e.g. `tests/fixtures/bench/exhaust-profile.json` — designed so the run completes without finding; bounded candidate count via maxCandidates if the adapter supports it... the adapter schema doesn't expose maxCandidates — the profile's own search-space estimate bounds it; keep the fixture small enough for a ~5-15s single-core run).
4. POST a crack job with `workers: 1`, wait terminal, read `summary.candidatesTested / elapsedMs` → cand/s. Repeat with `workers: cpus()` (16 on Ark).
5. Report the measured ratio; PASS target ≥4× (conservative vs near-linear PBKDF2 expectation), honest report otherwise.
6. Also run the SAME bench against the pre-change baseline (git stash / worktree of main) OR record the single-core number as baseline (the pool path didn't exist before, so "before" = workers-ignored single-core — measuring workers=1 on the NEW build IS the baseline; the ratio is the proof).
7. Kill server; exit 0/1; numbers printed for the report.

## 4. Design: key-forensics async repair + shared yield helper (fixes 3)

- New shared helper `src/utils/yield-loop.ts`: `export async function yieldToEventLoop(): Promise<void> { await new Promise<void>((r) => setImmediate(r)); }` — replaces the triplicated inline blocks in crack/brain/passphrase engines (M4 T7 fix-forward) AND is used by the repair engines.
- `src/key-forensics/repair-engine.ts`: `enumerateCandidates` stays a sync generator (pure); the CONSUMPTION loops in `wif-repair.ts`/`xprv-repair.ts` become async (`repairWif`/`repairXprv` return Promises), yielding per PROGRESS_EVERY chunk (1M examined — cancel-check granularity: also check `shouldCancel` every 10k examined for responsiveness).
- New options on the repair functions: `shouldCancel?: () => boolean` → engines stop at the next chunk with a `cancelled` marker in the result (additive result field, mirroring the seed-recover pattern).
- `runKeyForensics` becomes async (CLI handler already lives in an action — awaits cleanly; CLI output byte-identical: same messages, same order; the onProgress→logger.info line stays).
- Root tests updated with `await` where they call repairWif/repairXprv directly (behavior-identical; test intent unchanged).
- Adapters: key-forensics adapter passes `ctx.shouldCancel` (new) and keeps the existing onProgress→emitProgress mapping (now live per chunk).
- Client: `CANCELLABLE_CAPABILITIES` += "key-forensics" (cancel only affects repair modes; fast modes complete instantly — documented).
- KeyForensicsPage: cancel affordance comes free via the shared panel once the capability is in the set.

## 5. Boundaries (from the goal)

- Additive src/ changes EXCEPT: the seed-engine worker-path rename (one string), the async conversion of repairWif/repairXprv/runKeyForensics (API shape change, CLI output byte-identical), and the yield-helper extraction (mechanical replacement).
- No new runtime dependencies (esbuild is dev-only). Offline holds. No new features.
- Root suite stays 368/3/1 (+await adaptations in existing key-forensics tests — intent preserved); ui:test 114/114 (+new); five gates green.

## 6. Polish queue (goal proof #5 — each fixed or ruled-deferred)

1. SYNC_TIMEOUT_MS NaN guard (config.ts: `Number.isFinite(n) && n > 0 ? n : DEFAULT`).
2. seedHex+mnemonic mutual-exclusion hint (KeyForensicsPage client-side).
3. IntakePage confirm-checkbox accessible name (label wrapping).
4. JobProgress per-capability counter hiding (base line shows only relevant counters per capability; crack shows candidatesTested only).
5. sse.ts done-refetch `.catch` (panel never misses onDone on a failed refetch).
6. JobDetailPanel: loading-job-indefinite on getJob failure (terminal error state) + job-record flash on jobId change (clear job state).
7. UTF-8 truncation boundary in fs/file (TextDecoder stream or trim to char boundary).
8. humanBytes duplication (2 copies → extract to ui/client/src/lib/format.ts now, ahead of the 3rd-occurrence trigger — cheap).
Ruled-deferred (carried, no action): symlink realpath, artifacts/forensics scanner seams, sealed-credential reports, Phantom/Monero, Playwright, dead `handle !== undefined`, checkpoint-resume gotcha.

## 7. Proof mapping

| Goal proof | Mechanism |
|---|---|
| 1. Workers emitted + pools spawn | build scripts emit 4 files per bundle; bench-pool.ts (Section 3) proves real multi-worker speedup from dist |
| 2. Benchmark ≥4× or honest report | bench-pool.ts output: workers=1 vs workers=N cand/s ratio, committed report in the task report |
| 3. key-forensics live counters + cancellable | ui test: repair job streams `examined` events (seams-test pattern) + cancel path test |
| 4. Five gates green | standard |
| 5. Queue cleared | Section 6 items fixed or ruled-deferred in the ledger |

## 8. Milestone sketch (for the plan)

- T1: yield helper extraction + engine de-duplication (mechanical, root suite proves parity).
- T2: worker emission — seed-engine rename, build-workers script, package.json scripts, esbuild devDep, dist emission assertions.
- T3: bench-pool.ts + fixture + baseline measurement + scaling report (proofs #1-runtime and #2).
- T4: key-forensics async repair refactor + cancel seam + root test adaptations + SSE counter test + CANCELLABLE_CAPABILITIES + KeyForensicsPage cancel (proof #3).
- T5: polish queue (Section 6) — one commit.
- T6: docs touch-ups (README/OPERATOR.md: workers now effective; counters note) + final gates.