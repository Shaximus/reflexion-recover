# Operator UI — design spec

**Date:** 2026-12-15
**Status:** approved-in-principle by Shax (operator mode, local web app, full CLI parity, Approach A with default stack); written under auto-mode goal — assumptions listed in §12
**Goal contract:** /goal objective "Build the reflexion-recover operator UI" (5 proof checks)

---

## 1. Purpose

A local web app that lets a human operate reflexion-recover directly — launching workflows, monitoring long-running jobs with live progress, browsing structured results, and revealing recovered secrets — instead of tasking an agent to drive the CLI. It covers all 14 CLI commands with purpose-built screens, anchored on the engagement pipeline documented in `docs/OPERATOR.md` (intake → identify → crack → decrypt → report → wipe) plus the v2 recovery suite (seed-recover, passphrase-crack, path-scan, brain-crack, key-forensics, artifacts, solana) and forensic carving.

### Non-goals

- Multi-user, accounts, or fine-grained auth (localhost trust model + optional token, §9).
- Cloud, sync, or any runtime network call (offline guarantee holds).
- Replacing the CLI — both surfaces coexist; the CLI is unchanged.
- Mobile-first responsive design (desktop operator use; usable-on-a-phone via Tailscale is a side effect, not a requirement).
- Reimplementing engine logic in the UI layer (adapters only, §4).

## 2. Users and scenarios

Primary user: Shax (operator) on the Ark workstation. Scenarios, in priority order:

1. **Engagement pipeline:** run intake questionnaire → identify a wallet file → crack it against a profile → decrypt → generate the client report → wipe the session. Long GPU/CPU jobs monitored live.
2. **Recovery suite:** partial-mnemonic recovery, passphrase cracking, path scanning, brain-wallet cracking, key forensics, artifact scanning, Solana import.
3. **Forensics:** carve plaintext mnemonics/keys from images; browse carved output.
4. **Results review:** reveal recovered secrets, copy addresses/keys, browse carved files, view/download reports.

## 3. Architecture

Approach A (in-process): a Hono HTTP server imports the existing TypeScript engines directly (same repo, same process boundary as the CLI but server-side), and a React+Vite+Tailwind SPA is served by that server in production and via the Vite dev server (proxied to the API) in development.

```
ui/
  server/            Hono app — API, jobs, SSE, secret reveal, fs browse/upload
    index.ts         entry (prod: serve ui/client/dist static + API)
    app.ts           Hono app factory (fetch-based, testable without listening)
    routes/          one router file per capability group
    jobs/            job registry, lifecycle, SSE broadcaster, cancellation
    adapters/        one adapter per CLI command — payload → engine call → DTO
    secrets.ts       in-memory secret vault (Map<jobId, secrets>), reveal policy
    fs.ts            allowed-roots path resolution, browse, upload
    config.ts        port, session-dir, bind host, token, allowed roots
  client/            React SPA
    src/pages/       one page per command surface + dashboard/jobs/results
    src/components/  SecretField, FilePicker, JobProgress, ResultsTable, ...
    src/api/         typed client + SSE hook
  tsconfig.json      extends root; separate from src/ tsconfig
scripts/             ui-dev, ui-build, ui-e2e (repo root scripts)
```

Boundaries (from the goal contract): new code lives in `ui/`, plus **minimal additive adapters** on existing modules (exported symbols where a domain function is not yet exported, and optional `cancel` hooks — §6). CLI behavior, existing tests, and fixtures are unchanged.

## 4. Engine integration (adapters)

Every CLI command gets a server adapter that imports domain modules — never the CLI command files' commander wiring:

| CLI command | Engine entry (verified exported) | Mode |
|---|---|---|
| intake | intake questionnaire logic (extracted to importable module if currently CLI-bound; else adapter reimplements the form→profile mapping) | sync |
| identify | `detectWallet()` | sync |
| crack | `crack()` / `CrackEngine` (src/crack/engine.ts) | job |
| decrypt | decrypt module + `getPlugin` | sync |
| report | report generator (session-dir, format) | sync |
| wipe | secure-wipe module (dry-run support) | job |
| seed-recover | `recoverSeed()` (src/seed-recover/engine.ts) | job |
| passphrase-crack | passphrase engine (src/seed-recover/passphrase-engine.ts) | job |
| path-scan | path scanner (src/seed-recover/path-scanner.ts) | sync |
| brain-crack | brain-wallet engine (src/brain-wallet/engine.ts) | job |
| key-forensics | nonce-reuse / repair / bip85 modules (src/key-forensics/) | job for repair modes; sync for nonce-reuse & bip85 |
| artifacts | artifact scanner (src/artifacts/) | job |
| solana | solana keypair import (src/cli/commands/solana.ts logic extracted to importable module) | sync |
| forensics | `carveWalletsFromImage()` + carver secret pass | job |

Adapter rules: validate payloads (zod — pinned in §12 assumption 4), call the engine, map results to DTOs, stream progress via the engine's existing onProgress/stats hooks, and route any secret material into the in-memory vault (§7) — never into job records, logs, or responses except explicit reveal.

**API audit step (first plan milestone):** importability check per row above; where a domain function is CLI-bound, extract it into the domain module (pure move, CLI imports the extracted symbol — zero behavior change) rather than copying logic.

## 5. API surface (REST + SSE)

- `GET /api/health` — version, session-dir, uptime.
- `GET /api/commands` — capability manifest (drives UI nav; each entry: id, label, mode sync|job, input schema).
- `POST /api/sync/<capability>` — request/response for sync capabilities; structured errors.
- `POST /api/jobs` — `{capability, params}` → `{jobId}`; starts async work.
- `GET /api/jobs` — registry listing (status, counts, timestamps; no secrets).
- `GET /api/jobs/:id` — one job record.
- `GET /api/jobs/:id/events` — SSE stream: `progress`, `result`, `error`, `done` events.
- `POST /api/jobs/:id/cancel` — cooperative cancellation (§6).
- `GET /api/jobs/:id/secret` — reveal endpoint (`Cache-Control: no-store`); 404/410 when the secret is gone (restart).
- `GET /api/fs?path=` — directory browse under allowed roots; `POST /api/upload` — small-file upload into session-dir/uploads.
- Static: SPA bundle served from the same origin (production); Vite proxy in dev.

## 6. Jobs: lifecycle, persistence, cancellation

- Registry: `<session-dir>/ui/jobs/<jobId>.json` — non-secret metadata only: capability, params (secrets masked), status, progress counters, result summary (addresses/counts/file paths), timestamps, error message.
- Lifecycle: `queued → running → (found|not-found|failed|cancelled)`; terminal states are final; registry is append-only per job (rewrite on transition), so a server restart shows the last known state and marks running jobs as `interrupted`.
- Cancellation: cooperative. Adapters pass an optional `cancel` signal that engine loops check at batch boundaries. This requires **small additive hooks** in the engine loops (crack, seed-recover, passphrase, brain-wallet, repair engine, carver, artifacts): an optional `shouldCancel?: () => boolean` (or AbortSignal) on their options — backward-compatible, CLI never passes it, no behavior change when absent. This is the sanctioned exception to "no engine rewrites" (additive option only). Where an engine resists (tight inner loop), the command ships without a cancel button and the constraint is reported (goal stop rule).
- Fast paths: sync capabilities run inline on the API request (with a server-side timeout, default 30s) — no job record.

## 7. Secrets lifecycle

- Server memory: `Map<jobId, secret>` populated when a job produces a secret (found password, recovered mnemonic, passphrase, private key). Never written to disk by the UI layer.
- Reveal: `GET /api/jobs/:id/secret` returns the secret for authenticated localhost/token clients; the SPA renders it behind a masked SecretField with reveal + copy actions.
- Restart semantics: secrets do not survive server restart. The registry flags the job; the UI shows "secret unavailable after restart — re-run or decrypt from checkpoint". Exception: `report` output already encrypts secrets (AES-256-GCM) per the existing design — reports remain the durable secret carrier, unchanged.
- Logs: server request logging never includes params' secret fields (mask by field name, same convention as secret-input.ts).
- Browser: no localStorage/sessionStorage writes of secret values; secrets live in React state of the open view only.
- Uploads: uploaded files are user-chosen inputs (vaults, profiles, keypairs) — stored under session-dir/uploads like CLI inputs; they are secrets-by-content and follow file permissions (0600).

## 8. File access model

- Server-side paths are primary (disk images and browser profiles are GB-scale — never uploaded). The fs browse API resolves and lists paths under allowed roots (default: `$HOME`, `/tmp`; overridable via `--allowed-roots`).
- Upload API for small inputs (< 50 MB default): vaults, profiles, keypair JSONs → session-dir/uploads.
- Carve/artifacts outputs: written to operator-chosen server-side paths (default session-dir/ui-output), browsable via the fs API and a Results view file browser.

## 9. Security & offline posture

- Bind 127.0.0.1 by default (port 4310, `--port` override). No auth on loopback (OS trust boundary).
- Non-loopback bind (`--host`) requires a token (`--token` or `UI_TOKEN` env): requests must carry `?token=` or an `Authorization: Bearer`; the SPA stores the token in memory (not storage) after a one-time prompt and attaches it to fetches; SSE uses the query param.
- Threat model: trusted localhost operator; LAN/Tailscale exposure is token-gated but not user-isolated (single operator). Documented limitation.
- Offline: no runtime network calls; no CDN (system font stack, bundled CSS); npm dependencies are build-time only.
- CSP: SPA served with a restrictive Content-Security-Policy (self-only scripts/styles).

## 10. UI screens

Shared components: `SecretField` (mask/reveal/copy), `FilePicker` (browse server-side + upload), `JobProgress` (SSE hook: counters, elapsed, throughput, cancel button), `ResultsTable` (addresses/keys), `FsBrowser`.

1. **Dashboard** — engagement pipeline stage tracker (intake→identify→crack→decrypt→report→wipe, per-session progress from checkpoints), active jobs, recent results, session-dir switcher.
2. **Pipeline pages** — Intake (multi-step questionnaire mirroring the CLI interview → profile.json), Identify (file picker → confidence + type), Crack (wallet + profile + options → job → progress → result with reveal), Decrypt (wallet + password paste-or-reveal + expected address → verification result), Report (session-dir + format → generated report view + download), Wipe (session-dir → dry-run preview → confirm → shredded result).
3. **Recovery suite pages** — SeedRecover, PassphraseCrack, PathScan, BrainCrack, KeyForensics (mode-aware form), Artifacts (paths + type filter + output dir), Solana (keypair file/base58 → import result).
4. **Forensics page** — carve an image (job) → output browser showing carved wallet fragments, mnemonic hits (reveal), key hits.
5. **Jobs view** — registry table: capability, status, progress, timestamps; click → job detail with SSE live log (counts only), cancel, result.
6. **Results view** — per-job structured results: found secret (SecretField), derived address tables, carved artifact files, report artifacts.

Navigation: sidebar grouped Engagement / Recovery suite / Forensics / Jobs; the manifest (`/api/commands`) drives it.

## 11. Error handling & degradation

- Sync endpoints: structured `{error: {code, message}}`; validation errors are 400s; engine errors are 500s with sanitized messages (no secret content).
- Jobs: errors land in the registry with the message; SSE emits `error` then `done`; UI shows a retry action.
- Known platform quirks surfaced honestly: better-sqlite3 ABI failure on Node 24 → structured SQLite passes degrade exactly as in the CLI (raw-scan fallback in artifacts; Bitcoin Core SQLite tests remain sanctioned-failing); worker pools remain dormant (tsup gap) — jobs run in-process; the UI does not claim parallelism it doesn't have.
- Server crash mid-job: registry marks `interrupted` on next boot; checkpoints from the CLI/engine remain valid for re-runs.

## 12. Assumptions (auto-mode decisions, open to revision)

1. Port 4310 default; session-dir default `<repo>/.ui-session` (gitignored), overridable via `--session-dir`/env; aligns with the CLI's session concept but stays separate from CLI checkpoints.
2. Additive `cancel` hooks in engine loops are within the goal boundary (backward-compatible options; CLI passes nothing).
3. Design/spec approval: presented in messages; implementation proceeds per auto-mode (Shax interjects if he objects). The goal's stop rule still applies.
4. Stack: Hono 4, React 18, Tailwind 3, TypeScript strict, Vitest (server tests reuse the root vitest config with a `ui/` project); zod for validation; Vite at the exact version pinned in the implementation plan.
5. `npm run ui:dev|ui:build|ui:test|ui:e2e` scripts added to package.json; existing scripts untouched.
6. Intake: the questionnaire logic is extracted to an importable module (pure move) rather than reimplemented; if extraction proves tangled, the adapter reimplements the form→profile mapping against the same validation rules.
7. Branch: `feature/operator-ui` (created); merged to main after proof via the finishing skill.

## 13. Testing & proof mapping

| Goal proof | Mechanism |
|---|---|
| 1. Root suite green | `npm test` unchanged (364+ passed, 3 sanctioned); UI server tests run under a dedicated `ui/vitest.config.ts` via `npm run ui:test` (Vitest 2 has no `projects` field; a separate config keeps the root suite byte-identical) |
| 2. UI typecheck+build | `npm run ui:build` (client tsc+vite build, server bundle) exit 0 |
| 3. Scripted E2E | `npm run ui:e2e`: boots the server, runs seed-recover against the oracle fixture via API, asserts SSE progress events, job completion, and result addresses; plus chrome-devtools screenshot/DOM verification during implementation milestones |
| 4. Secret hygiene | grep assertions in tests: registry files, server logs, and API responses contain no secret values after jobs complete; reveal endpoint is the only carrier |
| 5. 14-command parity | smoke matrix test: every capability's form schema + sync/job endpoint exercised with a minimal valid payload (synthetic fixtures), asserting a structured result or clean error |

Server-layer tests use Hono's `app.fetch` (no listening socket); adapters tested against real engine calls with the repo's synthetic fixtures; no mocks where real calls are cheap.

## 14. Milestones

- **M1 — Vertical slice:** server skeleton, config, health/manifest, fs browse, job registry + SSE + cancel hooks, crack + seed-recover adapters, dashboard + Jobs + Results shells. Proof #3 becomes achievable here.
- **M2 — Engagement pipeline:** intake/identify/decrypt/report/wipe adapters + pages; secret vault + reveal; session switcher.
- **M3 — Recovery suite:** passphrase-crack, path-scan, brain-crack, key-forensics, artifacts, solana, forensics adapters + pages.
- **M4 — Hardening:** 14-command smoke matrix, secret-hygiene greps as tests, CSP, token auth, ui:e2e script, docs (README + OPERATOR.md UI section), final review + merge.

## 15. Out-of-scope backlog (explicitly deferred)

Playwright E2E, i18n, theming, multi-session concurrency limits, GPU telemetry, report PDF styling beyond existing capability, mobile-optimized layouts, plugin/theme system, replacing the CLI.