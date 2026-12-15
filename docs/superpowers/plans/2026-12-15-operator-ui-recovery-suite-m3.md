# Operator UI M3 — Recovery Suite Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Bring the seven v2 recovery-suite commands (passphrase-crack, path-scan, brain-crack, key-forensics, artifacts, solana, forensics) into the operator UI, completing the 14-command full-parity surface the goal requires.

**Architecture:** Identical to M2: thin server adapters calling the CLI's importable `runX()` functions with quiet capture-sink contexts; sync endpoints for fast capabilities (path-scan, solana), persisted jobs with SSE for slow ones (passphrase-crack, brain-crack, key-forensics, artifacts, forensics); secrets via inline no-store responses (sync) or the in-memory vault + reveal (jobs). Manifest grows to 14 entries; client gains seven pages following the M2 exemplars. ONE additive src/ change: `SolanaCommandResult.privateKey?` (Task 2).

**Tech Stack:** unchanged from M1/M2 (Hono 4, zod, tsup, React 18, Vite, Tailwind 3, vitest, tsx). No new dependencies.

**Spec references:** design spec §4 (adapter rows for these commands) + §10 (recovery suite pages); M1 plan `docs/superpowers/plans/2026-12-15-operator-ui-platform.md`; M2 plan `docs/superpowers/plans/2026-12-15-operator-ui-pipeline-m2.md`. **Pattern exemplars in-repo (read these first, follow their structure verbatim):** adapters — `ui/server/src/adapters/crack.ts` (job) and `decrypt.ts` (sync); routes — `ui/server/src/routes/sync.ts` (sync pattern) and the jobs path (generic); pages — `ui/client/src/pages/CrackPage.tsx` (job page), `IdentifyPage.tsx`/`DecryptPage.tsx` (sync pages), `WipePage.tsx` (preview-then-act pattern for artifacts/forensics output handling).

## Global Constraints

- OFFLINE; no new runtime dependencies; production deps stay CLI-only.
- Additive-only src/ changes: EXACTLY ONE this milestone — `SolanaCommandResult.privateKey?: string | null` (set when emitted; CLI ignores). Everything else lives in ui/.
- Secrets: sync responses return secrets inline with `Cache-Control: no-store` (solana privateKey) and NEVER persist them; job secrets go to the vault + reveal endpoint. Inputs carrying secrets (mnemonic, passphrase, key material) are masked in registry params by key name — the SECRET_KEY regex covers mnemonic/passphrase/password but NOT a bare `key`, so key-forensics' damaged-key-material param is named `privkey` on the wire (regex-matched → masked on disk) and the adapter maps it to the command's `key` field. See Task 2.
- artifacts/forensics write SECRETS to outputDir files by design (M1 carve convention): UI defaults outputDir under `<sessionDir>/ui/` (gitignored) and shows the ⚠ warning convention.
- key-forensics repair modes (wif-repair, xprv-repair) run SYNCHRONOUSLY inside the job (runKeyForensics is sync) — they block the server event loop for their duration. UI guard: maxUnknown defaults to ≤2, hard-capped at 4 in the form; no cancel for repair modes; document in the page + report. nonce-reuse/bip85 modes are fast (<1s) — same job wrapper is fine.
- Allowed-roots: every user-supplied path (signatures file, key material is inline not a path; artifacts paths; forensics image + outputDir; profiles) resolved via resolveWithinRoots with cfg/JobContext allowedRoots, clean failed outcomes.
- Root suite unchanged (368/3/1 + any new root tests); ui:test, ui:typecheck, ui:build, ui:e2e green throughout; trailing newlines (tail -c1); NodeNext .js imports; import depths: ui/server/src/* → ../../../src/, ui/server/src/{adapters,routes}/ → ../../../../src/; conventional commits; ONE commit per task.

## Audited command contracts (verified 2026-12-15 against src/cli/commands/)

| Command | runX | Mode | Input (secrets in CAPS) | Result highlights |
|---|---|---|---|---|
| passphrase-crack | `runPassphraseCrack` (async) | JOB | MNEMONIC, address, coin, profile, addresses?, gpu? | PassphraseCrackOutcome {ok, found, passphraseRecovered, candidatesTested, elapsedMs, ...} — passphrase value NOT in outcome (vault it: read the runX body for where the passphrase is produced; if unavailable, ADDITIVE `PassphraseCrackOutcome.passphrase?: string` — second additive field, CLI ignores) |
| path-scan | `runPathScan` (async) | SYNC | MNEMONIC, passphrase?, coin, depth | PathScanOutcome {ok, groups: PathScanGroup[] (addresses NOT secret), reportLines, error?} |
| brain-crack | `runBrainCrack` (async) | JOB | address, coin, profile, gpu? | BrainCrackOutcome {ok, found, passphraseRecovered, candidatesTested, invalidKeysSkipped, elapsedMs, throughput, ...} — same vault question as passphrase-crack |
| key-forensics | `runKeyForensics` (SYNC fn) | JOB (wrapper) | mode, key?/signatures?/pubkey?/maxUnknown?/all?/MNEMONIC-family (bip85) | KeyForensicsResult {ok, mode, message, secretCount} — recovered secrets NOT in result (message only); adapter drains the quiet ctx sink to extract secret values? NO — message carries counts; secrets for repair modes: read runKeyForensics body for where repaired keys land; if message-only, secrets stay in the quiet sink (drain + expose) or an additive result field — inspect and choose, document |
| artifacts | `runArtifacts` (async) | JOB | paths[], type, outputDir? | ArtifactsResult {ok, implemented, message, reportLines, hitCount, scannedFileCount, outputDir?} — hit details: read the body; if hits aren't in the result, the UI shows counts + outputDir files (fs browse) |
| solana | `runSolana` (async) | SYNC | keypair (path or literal — literal is a SECRET on argv in CLI; UI form: file path preferred), out? | SolanaCommandResult {ok, address (non-secret), privateKeyEmitted, written, error?} + ADDITIVE privateKey?: string |
| forensics | `runForensics` (async) | JOB | image, outputDir | ForensicsResult {ok, implemented, message, reportLines, candidateCount, outputDir} — carved secret FILES in outputDir (fs browse) |

## File Structure

```
ui/server/src/adapters/   passphrase-crack.ts, brain-crack.ts, key-forensics.ts, solana.ts, artifacts.ts, forensics.ts, path-scan.ts   NEW (7)
ui/server/src/routes/     sync.ts MODIFY (+3 sync endpoints: path-scan... wait — path-scan is sync; solana sync) 
ui/server/src/manifest.ts MODIFY (14 entries)
ui/server/src/index.ts    MODIFY (register 5 job runners)
ui/client/src/pages/     PassphraseCrackPage.tsx, BrainCrackPage.tsx, KeyForensicsPage.tsx, PathScanPage.tsx, SolanaPage.tsx, ArtifactsPage.tsx, ForensicsPage.tsx   NEW (7)
ui/client/src/api/client.ts MODIFY (7 fetcher groups)
ui/client/src/App.tsx    MODIFY (7 nav cases replacing placeholders — ComingSoonCard already removed; placeholders gone with it)
src/cli/commands/decrypt-adjacent: solana.ts ADDITIVE privateKey field ONLY
```

---

### Task 1: passphrase-crack + brain-crack job adapters

**Files:**
- Create: `ui/server/src/adapters/passphrase-crack.ts`, `ui/server/src/adapters/brain-crack.ts`, `ui/server/src/adapters/recovery-suite.test.ts` (shared test file for this task's two runners)
- Modify: `ui/server/src/index.ts` (register both), possibly `src/cli/commands/passphrase-crack.ts` + `brain-crack.ts` (additive secret field IF the outcome lacks it — inspect first)

**Interfaces:**
- Consumes: `runPassphraseCrack`, `runBrainCrack` + Input/Outcome types; JobRunner/JobContext; createQuietContext; resolveWithinRoots; SecretVault (via outcome.secret → JobService onSecret, M1 machinery).
- Produces:
  - Job capability `"passphrase-crack"`: params `{ mnemonic: string; address: string; coin: "btc"|"eth"|"cosmos"; profileFile: string; addresses?: number; gpu?: boolean }` (profileFile resolved within roots; addresses int>0 default 1; gpu default TRUE for CLI parity). Secret: the mnemonic INPUT (vault? no — inputs aren't revealed; registry masks `mnemonic` key ✓). Outcome: found → status "found" + secret `{name:"passphrase", value}`; summary {found, candidatesTested, elapsedMs, passphraseRecovered, coin, address}.
  - Job capability `"brain-crack"`: params `{ address: string; coin: "btc"|"eth"; profileFile: string; gpu?: boolean }`. Outcome: found → secret `{name:"passphrase", value}`; summary {found, candidatesTested, elapsedMs, throughput, invalidKeysSkipped, coin, address}.
  - PASSPHRASE VALUE plumbing: inspect both runX bodies — if the outcome doesn't carry the recovered value, add the additive optional field (`PassphraseCrackOutcome.passphrase?: string`, `BrainCrackOutcome.passphrase?: string`) set when found; CLI ignores. If it DOES carry it, no src change. Document which path was taken.

- [ ] **Step 1: Inspect** the two runX bodies for the recovered-passphrase value; decide the additive field question.
- [ ] **Step 2: Failing tests** (recovery-suite.test.ts, composition follows adapters/crack.test.ts): (a) passphrase-crack happy path — oracle mnemonic "fortune balcony kiss bottom dream obey repair legal actress hurdle offer dry" + a chosen passphrase + a direct-guess profile containing it + the address derived WITH that passphrase (derive once in-test via mnemonicToSeedSync + deriveAddresses, or reuse pinned vectors from tests/unit/passphrase-crack.test.ts) → terminal found → reveal returns the passphrase; registry disk grep: no mnemonic words, no passphrase. (b) brain-crack happy path — address = SHA256("correct horse battery staple") uncompressed P2PKH vector 1JwSSubhmg6iPtRjtyqhUYYH7bZg3Lfy1T (pinned in tests/unit/brain-wallet.test.ts) + profile with that passphrase as direct guess → found → reveal. (c) negative: wrong address → not-found. (d) invalid params → failed.
- [ ] **Step 3: Implement** adapters following adapters/crack.ts structure verbatim (zod schema, safeParse generic 400, quiet ctx + finally-destroy, roots resolution for profileFile, cancel threading via ctx.shouldCancel — CHECK: do runPassphraseCrack/runBrainCrack accept a cancel seam? If not, jobs ship without cancel for these two (document; no src surgery this task unless trivially additive like Task 4's pattern).
- [ ] **Step 4: Register** in index.ts; manifest entries appended in Task 4 (keep this task compiling without them — or append these two entries here and Task 4 appends the rest; choose and document).
- [ ] **Step 5: Gates** — ui:test (64 + new), root 368/3/1 (additive src fields don't move it), typecheck, build, e2e; newlines; commit `feat(ui): passphrase-crack + brain-crack job adapters`.

---

### Task 2: key-forensics job adapter + solana sync adapter (+ additive privateKey)

**Files:**
- Create: `ui/server/src/adapters/key-forensics.ts`, `ui/server/src/adapters/solana.ts`, `ui/server/src/adapters/key-forensics.test.ts`, `ui/server/src/adapters/solana.test.ts`
- Modify: `src/cli/commands/solana.ts` (ADDITIVE `privateKey?: string | null` on SolanaCommandResult), `ui/server/src/routes/sync.ts` (POST /api/sync/solana), `ui/server/src/index.ts` (register key-forensics runner)

**Interfaces:**
- Consumes: `runKeyForensics` (SYNC), `KeyForensicsInput`/`KeyForensicsResult`; `runSolana`, `SolanaCommandInput`/`SolanaCommandResult`; resolveWithinRoots; createQuietContext.
- Produces:
  - Job capability `"key-forensics"`: params `{ mode: "wif-repair"|"xprv-repair"|"nonce-reuse"|"bip85"; privkey?: string; signatures?: string; pubkey?: string; maxUnknown?: number; all?: boolean; mnemonic?: string; mnemonicFile?: string; apps?: string; indices?: string; language?: number }` (mirror the CLI command's flag surface exactly — READ its zod/option definitions first; the damaged-key-material param is `privkey` ON THE WIRE per the note below).
  - Signatures file path resolved within roots; maxUnknown capped 1..4 server-side; repair modes block the event loop (documented). NOTE on param naming: the registry masks params by KEY NAME at POST /api/jobs time, and SECRET_KEY does not match a bare "key" — so the UI param for the damaged key material is named `privkey` (matches the regex → masked to "***" on disk), and the adapter maps `privkey` → `KeyForensicsInput.key`. No regex or src change needed.
  - Secret extraction: read runKeyForensics — repaired keys/derived entropy land in `message` or reportLines? If values aren't in KeyForensicsResult, drain the quiet ctx (logger.reportSecret wrote them to the capture sink) and parse... NO — parsing is fragile. BETTER: the adapter calls runKeyForensics with a quiet ctx, and for modes that produce secrets, adds an additive `KeyForensicsResult.secrets?: {name,value}[]` — inspect first; if the command function has the values in hand where it calls reportSecret, this additive field is ~5 lines. Document the choice.
  - Sync route `POST /api/sync/solana` body `{ keypair: string; out?: string }` — keypair may be a PATH (resolved within roots) or a literal base58/base64 secret string (the CLI accepts both; adapter: if the value exists as a file path under roots → treat as path; else treat as literal — document the heuristic); response `{ result: SolanaCommandResult-minus-privateKey, secrets: [{name:"privateKey", value}] | [] }` + no-store.

- [ ] **Step 1: Inspect** runKeyForensics + runSolana bodies for value plumbing; decide additive fields.
- [ ] **Step 2: Failing tests** — key-forensics: (a) wif-repair on a 1-mask damaged WIF (tests/unit/key-forensics.test.ts has the pattern + KEY1/WIF sources) → found + secret revealed; (b) nonce-reuse on a constructed reused-nonce pair (tests/unit/key-forensics.test.ts constructs them — reuse the helper approach) → key recovered; (c) bip85 with oracle mnemonic → app 32' WIF matches the pinned vector. solana: (d) golden vector from tests/unit/solana.test.ts → address matches + privateKey secret revealed + no-store header.
- [ ] **Step 3: Implement** adapters + route + additive fields.
- [ ] **Step 4: Gates** + commit `feat(ui): key-forensics job adapter + solana sync adapter (+ additive privateKey/secrets fields)`.

---

### Task 3: artifacts + forensics job adapters (outputDir secret-file convention)

**Files:**
- Create: `ui/server/src/adapters/artifacts.ts`, `ui/server/src/adapters/forensics.ts`, `ui/server/src/adapters/scan-jobs.test.ts`
- Modify: `ui/server/src/index.ts` (register both runners)

**Interfaces:**
- Produces:
  - Job `"artifacts"`: params `{ paths: string[]; type?: "browser"|"clipboard"|"shell"|"exports"|"notes"|"all"; outputDir?: string }` — each path resolved within roots; outputDir defaults to `<sessionDir>/ui/artifacts-output` (secrets-on-disk by design: scanner writes hit files there; UI shows the ⚠ convention + lists outputDir via /api/fs after the job). Summary {found:true-on-success, note:"<hitCount> hits in <scannedFileCount> files", hitCount, scannedFileCount, outputDir}.
  - Job `"forensics"`: params `{ image: string; outputDir?: string }` — image resolved within roots (images are GB-scale: server-side path ONLY, never upload); outputDir defaults to `<sessionDir>/ui/forensics-output`; summary {found:true-on-success, note:"<candidateCount> candidates carved", candidateCount, outputDir}.
  - Hit/carve DETAILS: results carry counts + outputDir; the UI browses outputDir files via the M1 fs API (GET /api/fs) — no new DTO surface. (If ArtifactsResult/ForensicsResult expose richer data, surface it; inspect.)

- [ ] **Step 1: Inspect** runArtifacts/runForensics bodies (hit reporting, outputDir behavior, warnings).
- [ ] **Step 2: Failing tests** — (a) artifacts: temp dir with a shell-history file containing the oracle mnemonic → job found-ish success, hitCount ≥ 1, secret file written under the default outputDir, registry disk clean of mnemonic words; (b) forensics: small synthetic image buffer→file with an embedded oracle mnemonic (tests/unit/forensic-scanner.test.ts has fixture patterns) → job success, candidateCount ≥ 1, carved files under outputDir; (c) paths outside roots → failed clean.
- [ ] **Step 3: Implement** + register + gates + commit `feat(ui): artifacts + forensics job adapters with output-dir secret convention`.

---

### Task 4: path-scan sync adapter + manifest completion (14 entries)

**Files:**
- Create: `ui/server/src/adapters/path-scan.ts`, `ui/server/src/routes/sync.test.ts` MODIFY (path-scan case), `ui/server/src/manifest.ts` MODIFY (7 new entries)
- Modify: `ui/server/src/routes/sync.ts` (POST /api/sync/path-scan)

**Interfaces:**
- `POST /api/sync/path-scan` body `{ mnemonic: string; passphrase?: string; coin?: "btc"|"eth"|"cosmos"|"sol"|"all"; depth?: number }` (depth 1..20 clamp; coin default "all") → runPathScan with quiet ctx → response `{ result: PathScanOutcome }` + no-store (mnemonic is request-body secret; groups/addresses are NOT secret). Errors → 500 sanitized.
- Manifest appended (labels): passphrase-crack (job), brain-crack (job), key-forensics (job), artifacts (job), forensics (job), path-scan (sync, /api/sync/path-scan), solana (sync, /api/sync/solana) → 14 total; app.test.ts manifest test updated to 14.

- [ ] **Step 1: Failing test** — path-scan with oracle mnemonic → 200, groups contain the pinned cosmos address (cosmos1nptjyl3... from M1 vectors) under the cosmos group; mnemonic absent from any persisted surface (sync = no registry; response is no-store); depth clamp (depth 0 → 400 or clamp-to-1, document).
- [ ] **Step 2: Implement** + manifest + gates (ui:e2e unaffected; app.test manifest count updated) + commit `feat(ui): path-scan sync adapter; manifest at full 14-command parity`.

---

### Task 5: Client A — PassphraseCrack, BrainCrack, KeyForensics pages

**Files:**
- Create: `ui/client/src/pages/PassphraseCrackPage.tsx`, `BrainCrackPage.tsx`, `KeyForensicsPage.tsx`
- Modify: `ui/client/src/api/client.ts` (fetchers), `ui/client/src/App.tsx` (wire 3 cases)

**Specs (follow CrackPage.tsx structure verbatim — launcher → startJob → useJobEvents → cancel → terminal reveal+summary):**
- **PassphraseCrackPage**: mnemonic textarea (SecretField-style masking: typed/pasted, React-state only, "no-store" comment); address text input; coin select; profile select (listProfiles + custom path); addresses number input (default 1, hint: raise if the wallet address sits deeper); gpu checkbox default checked. Terminal: found → reveal PASSPHRASE + summary (candidatesTested, elapsed, throughput if present); reportLines-free per M2 convention.
- **BrainCrackPage**: address text input; coin select (btc|eth only); profile select + custom; gpu checkbox. Terminal: found → reveal PASSPHRASE + summary (candidatesTested, elapsedMs, throughput, invalidKeysSkipped).
- **KeyForensicsPage**: mode select (4 modes) switching the form: wif-repair → damaged-key textarea (mask display optional — the damaged WIF is secret-adjacent) + maxUnknown number (default 2, max 4) + "enumerate all" checkbox; xprv-repair → damaged-xprv textarea + same knobs; nonce-reuse → signatures file path + optional pubkey; bip85 → mnemonic textarea + apps/indices text inputs (CLI defaults). Warning banner on repair modes: "repair enumeration runs synchronously on the server — the UI may be briefly unresponsive; keep maxUnknown low." Terminal: secret reveal (name from server) + message/summary; failed → error.

- [ ] **Steps:** api fetchers; 3 pages; App wiring; gates (typecheck+build+root+ui:test+e2e); newlines; commit `feat(ui): passphrase-crack, brain-crack, key-forensics pages`.

---

### Task 6: Client B — PathScan, Solana, Artifacts, Forensics pages

**Files:**
- Create: `ui/client/src/pages/PathScanPage.tsx`, `SolanaPage.tsx`, `ArtifactsPage.tsx`, `ForensicsPage.tsx`
- Modify: `ui/client/src/api/client.ts`, `ui/client/src/App.tsx` (wire 4 cases)

**Specs:**
- **PathScanPage** (sync, IdentifyPage/DecryptPage pattern): mnemonic textarea (masked); optional passphrase masked input; coin select (default all); depth number (default 5); submit → postPathScan → results: grouped tables per coin group (path → address, non-secret, full display) + copy-per-row or per-group; errors → banner.
- **SolanaPage** (sync): keypair input — file path text + hint (literal paste allowed; note argv-vs-form: the form body keeps literals off ps aux); submit → postSolana → card: address (display, copy) + SecretField reveal for privateKey + written path if any.
- **ArtifactsPage** (job, WipePage preview-then-act flavor): paths — multi-line textarea (one server-side path per line) OR a fs-browse picker (M1 /api/fs) if cheap; type select (browser|clipboard|shell|exports|notes|all, default all); outputDir text input (default shown from a documented placeholder: <sessionDir>/ui/artifacts-output); submit → job → progress → terminal: counts (hitCount, scannedFileCount) + note + outputDir file list via GET /api/fs (names/sizes; mnemonic files revealable via SecretField after reading content? — NO: fs returns listings only; clicking a file shows its content via a new tiny endpoint? M1 has no file-read endpoint. DECISION: add GET /api/fs/file?path=<within roots> → {content} (text only, size-capped 1MB, no-store) in this task's server slice — small additive route; or skip content viewing and show the warning "open carved files from the server filesystem". PICK: add the read endpoint (it also serves forensics carved files) — 15 lines, test it.)
- **ForensicsPage** (job): image path input (server-side path, hint: GB-scale, never upload); outputDir default `<sessionDir>/ui/forensics-output` + warning banner (M1 carve convention text); submit → job → progress → terminal: candidateCount + note + outputDir file browser via /api/fs + the new file-read endpoint (mnemonic files viewable with reveal-style masking).

- [ ] **Steps:** fs-file endpoint + test; api fetchers; 4 pages; App wiring; gates; newlines; commit `feat(ui): path-scan, solana, artifacts, forensics pages + file-read endpoint`.

---

### Task 7: M3 verification — gates, E2E, chrome-devtools walkthrough

- [ ] **Step 1:** all five gates at HEAD.
- [ ] **Step 2:** chrome-devtools walkthrough (server from dist): every new page exercised end-to-end — passphrase-crack (oracle mnemonic + chosen passphrase + direct-guess profile → found + reveal), brain-crack (the 1JwSSubhmg6... vector + profile → found), key-forensics (wif-repair on a 1-mask damaged WIF → secret revealed; nonce-reuse on a constructed pair if fixtures allow), path-scan (oracle mnemonic → pinned cosmos address visible in groups), solana (golden-vector keypair file → address + privateKey reveal), artifacts (temp dir with shell-history file containing the oracle mnemonic → hits + carved file readable via the fs-file endpoint), forensics (synthetic image with embedded mnemonic → candidates carved + file viewable). Screenshots to .ui-session/e2e-shots/ (one per page group).
- [ ] **Step 3:** hygiene greps: server log + registry JSONs contain no oracle words / no passphrase values / no privateKey values.
- [ ] **Step 4:** record evidence in the report; fix-forward anything small; commit if fixes land.

---

## Milestone exit criteria (M3 = goal proof #5 complete)

- [ ] All 14 commands reachable in the UI with passing smoke checks (walkthrough evidence)
- [ ] Manifest lists 14 entries; app.test manifest assertions updated
- [ ] Root suite green (368 + new root tests / 3 sanctioned / 1); ui:test, typecheck, build, e2e green
- [ ] src/ delta is exactly: SolanaCommandResult.privateKey + (T1's secret fields if needed) + (T2's KeyForensicsResult.secrets if needed) — all additive optional; CLI untouched
- [ ] No new runtime dependencies

## Execution handoff

Subagent-driven development: fresh implementer per task, task review after each, briefs from this plan. Tasks 1-4 sequential (server; manifest completion last); Tasks 5-6 sequential (client; each depends on its server task's endpoints); Task 7 last.

Deferred beyond M3 (M4 hardening): token auth enforcement + non-loopback bind; a11y items (aria-current, role=alert, labels); engine progress seam for crack/repair jobs (live counters); sync endpoint timeouts; report sealed-credentials integration; README/OPERATOR.md UI documentation; Playwright client tests (optional).