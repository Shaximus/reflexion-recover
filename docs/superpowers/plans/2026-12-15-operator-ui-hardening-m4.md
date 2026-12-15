# Operator UI M4 — Hardening Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Hardening milestone — live progress counters for the job engines that already compute them, token auth for non-loopback exposure, a shared job-detail panel replacing five copies, an accessibility pass, the remaining form exposures, sync timeouts, and operator documentation. After M4 the operator UI is the goal's final state: a production-shaped local app with full 14-command parity.

**Architecture:** Additive-only src/ threading of existing internal progress callbacks (audited: passphrase-crack → crackPassphrase onProgress {tested, elapsedMs}; brain-crack → crackBrainWallet onProgress same shape; key-forensics → repairWif/repairXprv onProgress (n: number) already routed to ctx.logger.info; crack → ProgressRenderer.update inside the batch loop). Adapters wire these to JobContext.emitProgress → SSE. Token auth is server middleware + a client one-time prompt. The shared Detail panel is a client refactor. No new runtime dependencies.

**Tech Stack:** unchanged (Hono 4, zod, tsup, React 18, Vite, Tailwind 3, vitest, tsx).

**Spec references:** design spec §9 (security posture: localhost default, token for non-loopback), §10 (shared components); M1-M3 plans for pattern precedent. This plan's task order: T1 seams → T2 token → T3 Detail extraction → T4 a11y+forms → T5 timeouts → T6 docs → T7 verification.

## Global Constraints

- OFFLINE; no new runtime dependencies.
- Additive-only src/ changes: optional onProgress fields on CrackOptions, CrackInput, PassphraseCrackInput, BrainCrackInput, KeyForensicsInput (and the threading inside runCrack/runPassphraseCrack/runBrainCrack/runKeyForensics to call them alongside existing internal behavior). CLI passes none of them → CLI output byte-identical. Root suite 368/3/1 throughout.
- Secrets discipline unchanged: progress events carry COUNTS ONLY (never candidate strings); JobProgress type gains additive optional counter fields.
- ui/ changes: JobProgress component renders whatever counters arrive (candidatesTested for crack; tested for passphrase/brain; examined for key-forensics repair) — generic counter rendering, no per-engine forks.
- Trailing newlines (tail -c1); NodeNext .js imports; import depths (ui/server/src/* → ../../../src, adapters/routes → ../../../../src); conventional commits; one commit per task; ui:e2e stays green.
- Allowed-roots, registry masking, vault, quiet-ctx conventions all inherited unchanged.

## Audited seam facts (verified 2026-12-15)

- `src/cli/commands/passphrase-crack.ts:133` — internal `onProgress: (p) => {throttled logger.info}` passed to crackPassphrase; p = {tested, elapsedMs, ...} (passphrase-engine.ts emits per verified batch).
- `src/cli/commands/brain-crack.ts:123` — same pattern into crackBrainWallet.
- `src/cli/commands/key-forensics.ts:144,194` — `onProgress: (n) => ctx.logger.info(...examined n...)` into repairWif/repairXprv (synchronous engines; repair mode blocks the event loop as documented).
- `src/crack/engine.ts:393-397` — `renderer.update({candidatesTested: tested, nowMs, password})` after each verified batch; no callback seam.
- artifacts/forensics — NO progress hooks anywhere in command or scanner; they stay counter-free (documented; deep scanner surgery is out of scope).

---

### Task 1: Progress seams — live counters for the four threaded engines

**Files:**
- Modify: `src/types/candidate.ts` (CrackOptions.onProgress?: (p: { candidatesTested: number }) => void), `src/crack/engine.ts` (call it beside renderer.update), `src/cli/commands/crack.ts` (CrackInput.onProgress?; thread into crack() options), `src/cli/commands/passphrase-crack.ts` (PassphraseCrackInput.onProgress?; call alongside the internal logger.info — both, not either/or), `src/cli/commands/brain-crack.ts` (same), `src/cli/commands/key-forensics.ts` (KeyForensicsInput.onProgress?: (n: number) => void; call alongside ctx.logger.info)
- Modify: `ui/server/src/types.ts` (JobProgress gains additive optional counters: candidatesTested?, tested?, examined?, elapsedMs? — keep existing fields), `ui/server/src/adapters/{crack,passphrase-crack,brain-crack,key-forensics}.ts` (wire onProgress → ctx.emitProgress with the capability's counter shape), `ui/client/src/api/client.ts` (JobProgressDTO mirrors), `ui/client/src/components/JobProgress.tsx` (render whichever counters are present, generically)
- Test: `ui/server/src/adapters/seams.test.ts` (new)

**Interfaces:**
- Produces: adapters emit progress events during runs; the client JobProgress shows live counters.

- [ ] **Step 1: Failing tests** — (a) adapter-level: run a crack job via composed app against the keplr fixture + a direct-guess profile SLOWED by a large profile or maxCandidates... simplest deterministic approach: unit-test the SEAM at the command-function level — call runPassphraseCrack/runBrainCrack with an onProgress spy and a profile guaranteed to produce ≥2 batches (oracle mnemonic, unknown passphrase not in direct guesses → full exhaustion of a small candidate space yields multiple batch progress emissions); assert the spy fired ≥1 time with a numeric counter. For crack(): call crack() directly with the fixture + spy, assert ≥1 emission. For key-forensics wif-repair: a 2-mask damaged WIF (512+ combos → ≥1 emission with maxUnknown 2). (b) SSE-level: one adapter test (passphrase-crack) asserting a `progress` event with counters arrives on the broadcaster during a job (subscribe before start; replay makes it race-free).
- [ ] **Step 2: Run to verify failure.**
- [ ] **Step 3: Implement** — additive fields + threading per the audit facts; adapters map to emitProgress (crack: {candidatesTested}; passphrase/brain: {tested, elapsedMs}; key-forensics: {examined: n}); JobProgressDTO/JobProgress render generically (show any present counter; keep existing examined/valid/verified/elapsedMs rendering).
- [ ] **Step 4: Gates** — ui:test (91 + new), root 368/3/1 (additive optional fields; CLI passes none), typecheck, build, e2e; newlines; commit `feat(ui): live progress seams for crack, passphrase-crack, brain-crack, key-forensics`.
- [ ] **Note:** artifacts/forensics stay counter-free — add the documented comment to their adapters (one line each) referencing this decision.

---

### Task 2: Token auth for non-loopback exposure

**Files:**
- Create: `ui/server/src/auth.ts` (+ `ui/server/src/auth.test.ts`)
- Modify: `ui/server/src/app.ts` (mount middleware), `ui/server/src/index.ts` (nothing new — cfg.token exists), `ui/client/src/api/client.ts` (token attach), `ui/client/src/App.tsx` or a small `TokenGate.tsx` (one-time prompt)

**Interfaces:**
- Produces:
  - Server: middleware on all /api/* AND the static app when `cfg.host` is non-loopback AND `cfg.token` is set: requests must carry `Authorization: Bearer <token>` or `?token=<token>`; mismatch → 401 `{error:{code:"unauthorized"}}`. Loopback host (127.0.0.1/localhost/::1) or no token configured → no gating (current behavior byte-identical). `/api/health` stays ungated (liveness probes).
  - Client: on boot, read `window.location.search` for `?token=`; if present AND non-empty, store in sessionStorage (session-scoped; token is not a secret-result — document) and strip it from the URL via history.replaceState; api<T> attaches `Authorization: Bearer` when a token is in memory/sessionStorage; 401 responses → a TokenGate screen asking for the token once (re-attach on success).
  - Config: `--token <t>` / `UI_TOKEN` already exist in loadConfig (M1) — verify wiring; add `--host` validation note (binding 0.0.0.0 without a token warns loudly at startup).

- [ ] **Step 1: Failing tests** — server: createApp with host "0.0.0.0" + token "s3cret" → GET /api/jobs without header → 401; with Bearer → 200; with ?token= → 200; wrong token → 401; /api/health → 200 ungated; host 127.0.0.1 + token set → ungated. Client: build/typecheck gates only (no client test stack).
- [ ] **Step 2: Implement** per the contract.
- [ ] **Step 3: Gates** — all five; newlines; commit `feat(ui): token auth for non-loopback exposure`.

---

### Task 3: Shared job-detail panel

**Files:**
- Create: `ui/client/src/components/JobDetailPanel.tsx`
- Modify: `ui/client/src/pages/{CrackPage,PassphraseCrackPage,BrainCrackPage,KeyForensicsPage,ArtifactsPage,ForensicsPage,WipePage,JobsPage}.tsx` (adopt the shared panel)

**Interfaces:**
- Produces: ONE Detail implementation fixing the inherited nits once: cancelled-guard on refetch, error cleared on jobId change, reveal() unmount guard, copy-setTimeout cleanup; props: `{ jobId: string | null, capability: string, cancellable: boolean (capability has a cancel seam — seed-recover, crack, wipe... verify per adapter), onDone?: (job) => void, extra?: (job) => ReactNode (page-specific terminal sections like OutputDirBrowser or summary grids) }`.
- SSE via useJobEvents internally; JobProgress internally; cancel button only when cancellable; terminal reveal only when secretAvailable; page-specific content via the extra render prop (per-page summaries stay page-owned).

- [ ] **Step 1: Extract** — read all current Detail implementations (they've drifted in small ways: WipePage has lastResult state, T5 pages have no-cancel, T6 pages have outputDir browsers); design the panel + per-page extras to cover every existing behavior (inventory first, then write, then migrate page-by-page).
- [ ] **Step 2: Migrate all 8 consumers**; behavior must be identical or strictly better (nits fixed); delete the per-page copies.
- [ ] **Step 3: Gates** — typecheck+build (the real gate for client refactors) + root + ui:test + e2e; newlines; commit `refactor(ui): shared JobDetailPanel — one implementation, guards fixed once`.

---

### Task 4: Accessibility pass + remaining form exposures

**Files:**
- Modify: `ui/client/src/App.tsx` (aria-current="page" on the active nav button), all pages (role="alert" on error banners; label htmlFor + id on inputs/selects/textareas — mechanical), `ui/client/src/pages/KeyForensicsPage.tsx` (bip85: add mnemonicFile path input + seedHex textarea — adapter already supports both; keep mnemonic textarea), `ui/client/src/pages/SolanaPage.tsx` (add optional `out` path input posting to the existing server support)

- [ ] **Steps:** mechanical a11y sweep (no behavior change); the two form exposures; gates; newlines; commit `feat(ui): a11y pass + bip85/solana form exposures`.

---

### Task 5: Sync endpoint timeouts

**Files:**
- Modify: `ui/server/src/routes/sync.ts` (wrap each handler's command promise: Promise.race with a 30s timer → 504 {error:{code:"timeout"}}; the abandoned promise gets a .catch to avoid unhandled rejections; document that the underlying work continues but its result is discarded)

- [ ] **Steps:** implement with a small helper (withTimeout(promise, ms)); one test: a handler whose command never resolves (test-only fake capability) → 504 after the (test-shortened) timeout — make the timeout injectable for tests (env or config field SYNC_TIMEOUT_MS default 30000); gates; commit `feat(ui): 30s sync timeouts with 504 responses`.

---

### Task 6: Operator documentation

**Files:**
- Modify: `README.md` (new "Operator UI" section: build/run commands, what it covers, token auth usage, port/session defaults), `docs/OPERATOR.md` (new section mirroring the manual's pipeline structure for the UI: dashboard, pipeline pages, recovery suite pages, jobs/SSE, secrets reveal discipline)

- [ ] **Steps:** write both sections (concise, match existing doc voice); docs-only gates (typecheck+build unaffected; run root suite once for hygiene); commit `docs: operator UI sections in README + OPERATOR.md`.

---

### Task 7: M4 verification — gates + walkthrough regression

- [ ] **Step 1:** all five gates at HEAD.
- [ ] **Step 2:** chrome-devtools regression: dashboard; one job page WITH live counters (crack the keplr fixture — JobProgress must show candidatesTested ticking); token auth manual check (start server with --host 0.0.0.0 --token t1, curl /api/jobs → 401, with header → 200, UI with ?token=t1 → works, TokenGate appears without); a11y spot-check (nav aria-current, one banner role). Screenshots to .ui-session/e2e-shots/ (m4-progress.png, m4-token-gate.png).
- [ ] **Step 3:** hygiene greps unchanged (registry + server log free of secrets); report evidence; fix-forward small issues; commit if fixes land.

---

## Milestone exit criteria (M4)

- [ ] Live counters visible for crack, passphrase-crack, brain-crack, key-forensics (repair modes) jobs
- [ ] Token auth enforced on non-loopback bind; loopback behavior byte-identical
- [ ] One shared JobDetailPanel; inherited nits fixed once
- [ ] a11y basics across the app; bip85 + solana forms complete
- [ ] Sync timeouts with 504s; README + OPERATOR.md documented
- [ ] All five gates green; root 368/3/1; ui:e2e green; no new runtime deps
- [ ] GOAL-LEVEL: all five goal proofs hold (root green; typecheck+build clean; seeded E2E with SSE+chrome-devtools; hygiene greps; 14-command smoke matrix — M3 walkthrough + M4 regression)

## Execution handoff

Subagent-driven development: fresh implementer per task, task review after each, briefs from this plan. T1→T7 sequential (T3 refactors what T1 touched; T7 last). T4's form exposures depend on T2/T3 landing first (KeyForensicsPage + SolanaPage are migrated in T3 — do T4 AFTER T3 to avoid merge churn; the order above already reflects that).

Deferred beyond M4 (documented backlog, not gaps): artifacts/forensics progress seams (scanner surgery); key-forensics repair engines' async refactor (their sync APIs admit no setImmediate yield — live counters arrive only as an end-of-repair burst; T7 review addition); shared yield-loop helper for the triplicated setImmediate blocks (extract when the 4th engine goes async); dist worker.js emission (workers param silently ignored in the bundle — pre-existing gap); report sealed-credentials integration; Playwright client tests; humanBytes extraction (3rd occurrence trigger); UTF-8 truncation boundary; symlink realpath in fs roots.
