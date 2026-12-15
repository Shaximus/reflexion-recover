# Operator UI M2 — Engagement Pipeline Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Bring the six engagement-pipeline commands (intake, identify, crack, decrypt, report, wipe) into the operator UI with a dashboard and manifest-driven navigation, plus the M1 final-review carry-forward batch.

**Architecture:** Server adapters call the EXISTING importable `runX(input)` functions from `src/cli/commands/*` with an injected quiet `CliContext` (capture-sink stdout), never reimplementing their logic. Sync capabilities run inline on API requests; slow ones (crack, wipe) run as persisted jobs with SSE. Secrets reach the UI only via the in-memory vault + reveal endpoint. Two additive `src/` field extensions (CrackOutcome.password, DecryptResult.mnemonic) follow the Task-6 additive pattern; the CLI ignores them.

**Tech Stack:** Same as M1 (Hono 4, zod, tsup, React 18, Vite, Tailwind 3, vitest, tsx). No new dependencies expected.

**Spec references:** `docs/superpowers/specs/2026-12-15-operator-ui-design.md` §4 (adapters), §10 (Dashboard + pipeline pages); M1 plan `docs/superpowers/plans/2026-12-15-operator-ui-platform.md`; M1 final-review carry-forward (in the M1 SDD ledger, quoted in Task 1).

## Global Constraints

- OFFLINE: zero runtime network calls; no new dependencies unless truly unavoidable (document).
- Secrets never on disk beyond existing conventions: registry/SSE/logs carry no secret values; capture-sink `ctx.out` buffers are in-memory and discarded; recall data (intake answers, profile JSON) lives on disk exactly as the CLI puts it there.
- Additive-only `src/` changes: CrackOutcome.password (Task 4), DecryptResult.mnemonic (Task 3), and NOTHING else in src/ — no behavior change when the fields are absent (CLI never reads them).
- Adapter rule (M1 final-review recommendation 3): NEVER put secrets in enum-like zod params (invalid_enum_value echoes received values into outcome.error → registry disk). String-typed secret params may fail type validation only in ways that echo values (e.g. password: 123) — acceptable; adapters use GENERIC validation-error text ("invalid params") when the schema carries a secret field, details to the report only.
- Root suite unchanged: 366 passed / 3 sanctioned / 1 skipped (plus this plan's new root tests where noted); ui:test and ui:typecheck gates keep passing; ui:e2e stays green.
- Trailing newlines on every created/touched file (verify `tail -c 1`); NodeNext `.js` imports in ui/server; strict TS; conventional commits.
- CLI behavior unchanged: the new src/ fields are additive; no CLI code reads them.
- Session-dir convention: UI artifacts live under `<cfg.sessionDir>/ui/` (profiles/, intake-answers/, uploads/ already established).

## Verified engine/CLI facts this plan builds on (audited 2026-12-15)

- `runCrack(input: CrackInput): Promise<CrackOutcome>` — src/cli/commands/crack.ts:55. CrackInput {walletFile, profileFile, workers?, maxCandidates?, gpu?, ctx}. CrackOutcome {ok, found, passwordRecovered, mnemonicRecovered, candidatesTested, elapsedMs, throughput, reportLines, error?}. NO password value today (additive field in Task 4). Handles detect → plugin resolve → crack → decrypt chain internally.
- `runDecrypt(input: DecryptInput): Promise<DecryptResult>` — src/cli/commands/decrypt.ts:53. DecryptInput {walletFile, password, expectedAddress?, ctx}. DecryptResult {ok, confirmed, status, verified, verificationDetails, address, recovered, reportLines, error?}. NO mnemonic value today (additive field in Task 3).
- `runReport(input: ReportInput2): Promise<ReportResult>` — src/cli/commands/report.ts:85. ReportInput2 {sessionDir, format, protectionPassword?, recoveredValue?, walletType?, verifiedAddress?, status?, ctx}. Non-TTY + no protectionPassword → unsealed report, never hangs (collectSecrets). ReportResult {ok, format, markdown, reportLines, error?}.
- `runIntake(input: IntakeInput): Promise<IntakeResult>` — src/cli/commands/intake.ts:43. IntakeInput {output, answersFile?, ctx}. loadAnswersFile reads a plain JSON record keyed by Question.name; buildProfile(answers) writes the profile to `output`. IntakeResult {ok, output, profile, reportLines, error?}.
- `runIdentify(input: IdentifyInput): Promise<IdentifyResult>` — src/cli/commands/identify.ts:113. {file, ctx} → {ok, detected, type, confidence, version, pluginAvailable, redactedParams, reportLines, error?}.
- `runWipe(input: WipeInput): Promise<WipeResult>` — src/cli/commands/wipe.ts:54. {sessionDir, dryRun, passes?, ctx} → {ok, dryRun, manifest, reportLines, error?}.
- `CliContext` — src/cli/context.ts:21: {verbose, logFile, sessionDir, out: NodeJS.WritableStream, logger}. `createContext(globalOpts, out)` builds it; logger.reportSecret writes to ctx.out (the capture sink). Checkpoints default to `<walletFile>.crack-checkpoint.json` (engine-internal, beside the wallet — UI does not manage them; resume is out of M2 scope).
- Intake data: `QUESTION_BANK: Question[]` + `CATEGORY_TITLES` + `CATEGORY_ORDER` — src/intake/questions.ts. Question {category, type: "input"|"confirm"|"list", name, message, choices?, default?, help?} — JSON-safe as-is.

## File Structure

```
ui/server/src/
  cli-context.ts          NEW — quiet createContext with capture-sink out + helper to build per-request contexts
  manifest.ts             NEW — full capability manifest (id, label, mode sync|job, endpoint) replacing the inline list in routes/health.ts
  adapters/
    intake.ts             NEW — questions endpoint backing + profile build via runIntake
    identify.ts           NEW — sync runIdentify
    decrypt.ts            NEW — sync runDecrypt (+ additive DecryptResult.mnemonic)
    crack.ts              NEW — job runner via runCrack (+ additive CrackOutcome.password)
    report.ts             NEW — sync runReport
    wipe.ts               NEW — job runner via runWipe (dry-run preview + confirmed run)
  routes/intake.ts        NEW — GET /api/intake/questions, POST /api/intake, GET /api/profiles
ui/client/src/
  api/client.ts           MODIFY — new endpoint types + fetchers
  components/FormShell.tsx NEW — form scaffold (sections, submit/error display) used by pipeline pages
  pages/DashboardPage.tsx  NEW — active jobs, recent results, session info, command launcher links
  pages/IntakePage.tsx     NEW — data-driven multi-step form from /api/intake/questions → profile
  pages/IdentifyPage.tsx   NEW — file path input → detection result card
  pages/CrackPage.tsx      NEW — launcher (wallet + profile select + gpu) → job → progress → reveal password
  pages/DecryptPage.tsx    NEW — wallet + password (paste or vault-reveal) + expected address → verification result + reveal mnemonic
  pages/ReportPage.tsx     NEW — session dir + format + optional protection password + metadata → report view/download
  pages/WipePage.tsx       NEW — dry-run preview → confirm → job → manifest result
  App.tsx                 MODIFY — nav + routing between Dashboard and command pages
```

---

### Task 1: Server chores — CLI-context bridge, carry-forward batch

Implements the M1 final-review first-commit-batch (≤20 lines of product code) plus the quiet-context bridge every M2 adapter uses.

**Files:**
- Create: `ui/server/src/cli-context.ts`, `ui/server/src/cli-context.test.ts`
- Modify: `ui/server/src/jobs/runner.ts` (pipeline .catch guard), `ui/server/src/app.ts` (clientDir-missing warning), `scripts/ui-e2e.ts` (comment + substring greps), `ui/server/src/app.test.ts` (replay-after-done unit test)
- Test: `ui/server/src/cli-context.test.ts` (new), `ui/server/src/app.test.ts` (+1)

**Interfaces:**
- Consumes: `createContext` (src/cli/context.ts), JobService/broadcaster (M1 Task 3), SseBroadcaster replay (M1 Task 3).
- Produces:
  - `createQuietContext(sessionDir: string | null): { ctx: CliContext; drain(): string[] }` — ctx with verbose:false, logFile:null, sessionDir passed through, `out` = an in-memory capture stream (Writable collecting chunks, never touching process.stdout). `drain()` returns and clears the captured output (discarded by adapters unless a page explicitly shows reportLines — reportLines come from results, not from the sink).
  - runner.ts pipeline wrapped: `void this.pipeline(...).catch(...)` — on unexpected pipeline rejection: force-transition the record to `failed` (best-effort; if the transition itself fails, log to server stderr) and publish `done` + close, so a job can never strand in `running` or crash the server.

- [ ] **Step 1: Write the failing tests**

`ui/server/src/cli-context.test.ts`:

```ts
import { describe, expect, it } from "vitest";
import { createQuietContext } from "./cli-context.js";

describe("createQuietContext", () => {
  it("captures output instead of writing to process.stdout", () => {
    const { ctx, drain } = createQuietContext("/tmp/sess");
    ctx.logger.report("hello sink");
    ctx.logger.reportSecret("secret-value");
    const captured = drain();
    expect(captured.join("")).toContain("hello sink");
    expect(captured.join("")).toContain("secret-value");
    expect(drain()).toEqual([]); // drain clears
  });
  it("passes sessionDir through", () => {
    const { ctx } = createQuietContext("/tmp/x");
    expect(ctx.sessionDir).toBe("/tmp/x");
  });
});
```

Add to `ui/server/src/app.test.ts` (replay-after-done regression lock on the c3b1aa4 TDZ fix):

```ts
// In the existing describe block, with the echo-runner-with-secret composition:
it("SSE stream replays a terminal done frame to a late subscriber without 500", async () => {
  // start + run an echo job to terminal state FIRST (no listener during the run),
  // THEN connect to /api/jobs/:id/events:
  //   const res = await app.request(`/api/jobs/${job.jobId}/events`);
  //   expect(res.status).toBe(200);
  //   const text = await res.text();
  //   expect(text).toContain("event: done");
});
```

(Write the full test body against the existing helpers in app.test.ts — the skeleton above states the contract: status 200, stream terminates, done frame present in the replayed body.)

- [ ] **Step 2: Run tests to verify failure** — `npm run ui:test` → FAIL (cannot resolve ./cli-context.js; the new app test fails with 500 or hangs pre-fix... note: the TDZ fix (c3b1aa4) already landed, so the replay test should PASS immediately — it is a regression LOCK, not a red-first test. Run it, confirm green, move on.)

- [ ] **Step 3: Implement cli-context.ts**

```ts
import { Writable } from "node:stream";
import { createContext, type CliContext } from "../../../src/cli/context.js";

/**
 * A CliContext whose terminal sink is an in-memory capture stream — server
 * adapters run CLI command functions WITHOUT polluting the server's stdout.
 * reportSecret/report lines land in the buffer; adapters discard it unless a
 * surface explicitly needs the captured text (reportLines come from results).
 */
export function createQuietContext(sessionDir: string | null): {
  ctx: CliContext;
  drain(): string[];
} {
  const chunks: string[] = [];
  const sink = new Writable({
    write(chunk, _enc, cb) {
      chunks.push(chunk.toString());
      cb();
    },
  });
  const ctx = createContext({ verbose: false, logFile: null, sessionDir }, sink);
  return {
    ctx,
    drain(): string[] {
      const out = chunks.slice();
      chunks.length = 0;
      return out;
    },
  };
}
```

Import path note: from `ui/server/src/` (cli-context.ts), the repo's src is `../../../src/cli/context.js`. Files in `ui/server/src/adapters/` or `ui/server/src/routes/` are one level deeper: `../../../../src/...`. Verify every such import with tsc, not memory.

- [ ] **Step 4: Carry-forward fixes**

1. `ui/server/src/jobs/runner.ts`: wrap the pipeline launch —
```ts
    void this.pipeline(runner, jobId, ctx).catch((err: unknown) => {
      // Unanticipated pipeline failure (e.g. registry I/O): force-fail the
      // record so a job can never strand in running or crash the process.
      try {
        this.registry.transition(jobId, {
          status: "failed",
          result: { found: false },
          error: err instanceof Error ? err.message : String(err),
        });
      } catch {
        console.error(`ui: pipeline failure could not be recorded for ${jobId}`);
      }
      this.broadcaster.publish(jobId, { event: "done", data: { jobId, status: "failed" } });
      this.broadcaster.close(jobId);
      this.cancelers.delete(jobId);
    });
```
2. `ui/server/src/app.ts`: inside the static block's else path — there is no else today; add after the `if (existsSync(clientIndex))` block:
```ts
  else if (process.env.UI_WARN_NO_CLIENT !== "0") {
    console.warn(`ui: client bundle not found at ${cfg.clientDir} — serving API only (run npm run ui:build)`);
  }
```
3. `scripts/ui-e2e.ts`: fix the "Subscribe to SSE BEFORE starting the job" comment (subscribe happens AFTER the POST; replay makes it race-free); replace the whitespace-split `hasOracleWord` with the substring regex `/fortune|balcony|hurdle/` applied to ALL THREE surfaces (registry text, server log, SSE raw).
4. `ui/server/src/app.test.ts`: the replay-after-done test from Step 1.

- [ ] **Step 5: Run everything** — `npm run ui:test && npm run ui:typecheck && npm test` → green; root suite unchanged (366/3/1 — no root tests touched).

- [ ] **Step 6: Commit** — `feat(ui): quiet CLI-context bridge + M1 final-review carry-forwards`

---
### Task 2: Intake backend — questions endpoint, profile building, profiles list

Implements the intake surface: a data-driven questionnaire served from the repo's own QUESTION_BANK, profile building via runIntake (answers-file flow), and a profiles list for the crack page.

**Files:**
- Create: `ui/server/src/routes/intake.ts`, `ui/server/src/adapters/intake.ts`, `ui/server/src/routes/intake.test.ts`
- Modify: `ui/server/src/app.ts` (mount intake routes)
- Test: `ui/server/src/routes/intake.test.ts`

**Interfaces:**
- Consumes: `QUESTION_BANK`, `CATEGORY_ORDER`, `CATEGORY_TITLES`, `Question` (src/intake/questions.ts); `runIntake`, `IntakeResult` (src/cli/commands/intake.ts); `createQuietContext` (Task 1); `resolveWithinRoots` (M1 Task 5); `UiConfig.sessionDir`.
- Produces:
  - `GET /api/intake/questions` → 200 `{ categories: { id: string; title: string }[]; questions: Question[] }` — served verbatim from the bank (categories flattened in CATEGORY_ORDER order with CATEGORY_TITLES titles).
  - `POST /api/intake` body `{ answers: Record<string, unknown>; name?: string }` (zod: answers = record of unknown; name optional, `^[A-Za-z0-9_-]{1,64}$`) → writes the answers JSON to `<sessionDir>/ui/intake-answers/answers-<timestamp>.json` (0600), then `runIntake({ output: <sessionDir>/ui/profiles/<name|profile>-<timestamp>.json, answersFile: <answers path>, ctx })` → 200 `{ ok, output, profile, reportLines }` | 400 validation | 500 sanitized error. Sync (fast).
  - `GET /api/profiles` → 200 `{ profiles: { name: string; path: string; modifiedMs: number; sizeBytes: number }[] }` — JSON files under `<sessionDir>/ui/profiles/`, newest first.
  - `intakeRoutes(cfg): Hono` + `profileRoutes(cfg): Hono` (both exported from routes/intake.ts).

- [ ] **Step 1: Write the failing test**

`ui/server/src/routes/intake.test.ts` — compose `createApp`-style minimal Hono with the intake routes mounted (follow the M1 fs.test.ts composition pattern: `loadConfig({ sessionDir: mkdtemp(...) })`):

```ts
// Case 1: GET /api/intake/questions returns the full bank grouped by category.
//   expect body.categories to equal CATEGORY_ORDER mapped to titles;
//   expect body.questions.length to equal QUESTION_BANK.length;
//   every question has category/type/name/message keys.
// Case 2: POST /api/intake with a minimal valid answers record
//   (use keys from QUESTION_BANK — e.g. pick 3 real question names from the bank
//   at runtime via body.questions — build answers {[q.name]: sensible value by type:
//   input→"test", confirm→true, list→choices[0]}) and name "smoke" →
//   200; the profile file exists under <sessionDir>/ui/profiles/; response.profile is an object;
//   the answers file exists under <sessionDir>/ui/intake-answers/.
// Case 3: POST /api/intake rejects a bad name (../escape) with 400.
// Case 4: GET /api/profiles lists the profile from case 2 (name/path/modifiedMs/sizeBytes).
```

(Write full assertions following the skeleton; values per Question.type as noted.)

- [ ] **Step 2: Run to verify failure** — `npm run ui:test` → FAIL (cannot resolve the routes module).

- [ ] **Step 3: Implement**

`ui/server/src/adapters/intake.ts`:

```ts
import { mkdirSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { QUESTION_BANK, CATEGORY_ORDER, CATEGORY_TITLES, type Question } from "../../../../src/intake/questions.js";
import { runIntake } from "../../../../src/cli/commands/intake.js";
import { createQuietContext } from "../cli-context.js";
import type { UiConfig } from "../types.js";

export interface QuestionsPayload {
  categories: { id: string; title: string }[];
  questions: Question[];
}

export function questionsPayload(): QuestionsPayload {
  return {
    categories: CATEGORY_ORDER.map((id) => ({ id, title: CATEGORY_TITLES[id] })),
    questions: QUESTION_BANK,
  };
}

export interface BuildProfileInput {
  answers: Record<string, unknown>;
  name: string;
}

export async function buildProfileFile(cfg: UiConfig, input: BuildProfileInput): Promise<{
  ok: boolean; output: string; profile: unknown; reportLines: string[]; error?: string;
}> {
  const stamp = Date.now();
  const answersDir = join(cfg.sessionDir, "ui", "intake-answers");
  const profilesDir = join(cfg.sessionDir, "ui", "profiles");
  mkdirSync(answersDir, { recursive: true, mode: 0o700 });
  mkdirSync(profilesDir, { recursive: true, mode: 0o700 });
  const answersPath = join(answersDir, `answers-${stamp}.json`);
  writeFileSync(answersPath, JSON.stringify(input.answers, null, 2) + "\n", { mode: 0o600 });
  const outputPath = join(profilesDir, `${input.name}-${stamp}.json`);
  const { ctx } = createQuietContext(cfg.sessionDir);
  try {
    const result = await runIntake({ output: outputPath, answersFile: answersPath, ctx });
    return {
      ok: result.ok,
      output: result.output,
      profile: result.profile,
      reportLines: result.reportLines,
      ...(result.error !== undefined ? { error: result.error } : {}),
    };
  } finally {
    ctx.out.destroy();
  }
}
```

(Import depths: adapters live at ui/server/src/adapters/ → repo src is `../../../../src/...` — four levels up. Verify with tsc.)

`ui/server/src/routes/intake.ts`:

```ts
import { Hono } from "hono";
import { readdirSync, statSync } from "node:fs";
import { join } from "node:path";
import { z } from "zod";
import type { UiConfig } from "../types.js";
import { questionsPayload, buildProfileFile } from "../adapters/intake.js";

const intakeSchema = z.object({
  answers: z.record(z.unknown()),
  name: z.string().regex(/^[A-Za-z0-9_-]{1,64}$/).optional(),
});

export function intakeRoutes(cfg: UiConfig): Hono {
  const app = new Hono();
  app.get("/api/intake/questions", (c) => c.json(questionsPayload()));
  app.post("/api/intake", async (c) => {
    const body = await c.req.json().catch(() => null);
    const parsed = intakeSchema.safeParse(body);
    if (!parsed.success) return c.json({ error: { code: "bad-request", message: "invalid params" } }, 400);
    try {
      const res = await buildProfileFile(cfg, {
        answers: parsed.data.answers,
        name: parsed.data.name ?? "profile",
      });
      if (!res.ok) return c.json({ error: { code: "intake-failed", message: res.error ?? "intake failed" } }, 500);
      return c.json({ ok: res.ok, output: res.output, profile: res.profile, reportLines: res.reportLines });
    } catch (err) {
      return c.json({ error: { code: "internal", message: err instanceof Error ? err.message : String(err) } }, 500);
    }
  });
  app.get("/api/profiles", (c) => {
    const dir = join(cfg.sessionDir, "ui", "profiles");
    let names: string[] = [];
    try { names = readdirSync(dir).filter((f) => f.endsWith(".json")); } catch { names = []; }
    const profiles = names
      .map((name) => {
        const path = join(dir, name);
        const st = statSync(path);
        return { name, path, modifiedMs: st.mtimeMs, sizeBytes: st.size };
      })
      .sort((a, b) => b.modifiedMs - a.modifiedMs);
    return c.json({ profiles });
  });
  return app;
}
```

Note the generic "invalid params" 400 text (no zod message echo — the answers record may carry secret-adjacent recall values). Mount in app.ts: `app.route("/", intakeRoutes(cfg));` after the existing route mounts, BEFORE the static block.

- [ ] **Step 4: Run tests + gates** — `npm run ui:test && npm run ui:typecheck && npm test` → green; root unchanged.

- [ ] **Step 5: Commit** — `feat(ui): intake backend — questions endpoint, profile building, profiles list`

---

### Task 3: Identify + Decrypt adapters (sync)

**Files:**
- Modify: `src/cli/commands/decrypt.ts` (ADDITIVE `mnemonic?: string | null` on DecryptResult, populated when recovered)
- Create: `ui/server/src/adapters/identify.ts`, `ui/server/src/adapters/decrypt.ts`, `ui/server/src/routes/sync.ts`, `ui/server/src/routes/sync.test.ts`
- Modify: `ui/server/src/app.ts` (mount sync routes)
- Test: `ui/server/src/routes/sync.test.ts`

**Interfaces:**
- Consumes: `runIdentify`/`IdentifyInput`/`IdentifyResult` (src/cli/commands/identify.ts); `runDecrypt`/`DecryptInput`/`DecryptResult` (src/cli/commands/decrypt.ts); `createQuietContext`; `resolveWithinRoots`; SecretVault (M1 Task 4).
- Produces:
  - `POST /api/sync/identify` body `{ file: string }` → file resolved within allowed roots → `runIdentify({ file, ctx })` → 200 `{ result: IdentifyResult }` (reportLines included; redactedParams are non-secret by construction) | 400 (bad path/validation) | 500 sanitized.
  - `POST /api/sync/decrypt` body `{ walletFile: string; password: string; expectedAddress?: string }` → file resolved within roots → `runDecrypt({ walletFile, password, expectedAddress, ctx })` → 200 `{ result, secrets }` with `Cache-Control: no-store`, where `result` is the DecryptResult MINUS the additive `mnemonic` field, and `secrets` is `[{ name: "mnemonic", value }]` when `result.recovered && result.mnemonic`, else `[]`. Rationale: sync results are never persisted (no job record, no registry entry), so returning the secret inline is safe; the vault remains job-only. No vault plumbing in this task.
  - `syncRoutes(cfg, opts?): Hono` where opts may carry the vault for future use (not needed now).
  - ADDITIVE src change: `DecryptResult.mnemonic?: string | null` — set by runDecrypt from its decryption output when recovered; CLI ignores the field.

- [ ] **Step 1: Write the failing test**

`ui/server/src/routes/sync.test.ts` (composition follows M1 fs.test.ts):

```ts
// Case 1: POST /api/sync/identify with a REAL fixture wallet
//   (tests/fixtures/keplr/test-vault.json if present — check; else any repo JSON
//   fixture the detector recognizes; else craft: identify on a JSON file that
//   detection scores low → expect 200 with detected:false, no crash).
//   Assert 200 + result.type is a string + result has confidence number.
// Case 2: POST /api/sync/identify with ?file=/etc (outside roots) → 400 outside-roots.
// Case 3: POST /api/sync/decrypt happy path — use the keplr fixture vault + the
//   oracle pipeline: derive a known password for the fixture the same way
//   tests/unit/decrypt.test.ts does (read that file for the fixture's password
//   or re-derive; if the fixture password is documented in its test, reuse it):
//   expect 200, result.ok true, and secrets contains the mnemonic when recovered;
//   Cache-Control: no-store present; response JSON contains the mnemonic ONLY in secrets.
// Case 4: POST /api/sync/decrypt wrong password → 200 with result.ok false (or
//   status not_confirmed per runDecrypt semantics — read the function; assert what
//   the engine actually does) and secrets absent.
```

- [ ] **Step 2: Run to verify failure.**
- [ ] **Step 3: Implement** — the additive decrypt.ts field first (read runDecrypt's body; find where the decrypted mnemonic is produced — `decryptWallet(...)` result — and populate `mnemonic` when `recovered`), then adapters + route. Route skeleton:

```ts
// routes/sync.ts
app.post("/api/sync/identify", async (c) => {
  const parsed = z.object({ file: z.string().min(1) }).safeParse(await c.req.json().catch(() => null));
  if (!parsed.success) return c.json({ error: { code: "bad-request", message: "invalid params" } }, 400);
  const resolved = resolveWithinRoots(cfg.allowedRoots, parsed.data.file);
  if (!resolved.ok) return c.json({ error: { code: resolved.reason, message: "path not under allowed roots" } }, 400);
  const { ctx } = createQuietContext(cfg.sessionDir);
  try {
    const result = await runIdentify({ file: resolved.path, ctx });
    return c.json({ result });
  } catch (err) {
    return c.json({ error: { code: "internal", message: err instanceof Error ? err.message : String(err) } }, 500);
  }
});
// decrypt: same shape; on success strip mnemonic from result into secrets[]:
//   const { mnemonic, ...rest } = result;
//   c.header("Cache-Control", "no-store");
//   return c.json({ result: rest, secrets: mnemonic ? [{ name: "mnemonic", value: mnemonic }] : [] });
```

- [ ] **Step 4: Run tests + gates.** Root suite: the decrypt.ts additive change must not alter any existing assertion (field is optional; existing tests construct/assert DecryptResult fields they know).
- [ ] **Step 5: Commit** — `feat(ui): identify + decrypt sync adapters (+ additive DecryptResult.mnemonic)`

---

### Task 4: Crack adapter (job) + capability manifest

**Files:**
- Modify: `src/cli/commands/crack.ts` (ADDITIVE `password?: string | null` on CrackOutcome, populated when found)
- Modify: `src/types/candidate.ts` (ADDITIVE `shouldCancel?: () => boolean` on CrackOptions + `cancelled?: boolean` on CrackResult) and `src/crack/engine.ts` (cancel check at loop-top, additive pattern identical to seed-recover Task 6; CrackEngine/worker paths unchanged)
- Create: `ui/server/src/adapters/crack.ts`, `ui/server/src/manifest.ts`, `ui/server/src/routes/crack.test.ts`
- Modify: `ui/server/src/routes/health.ts` (manifest-driven /api/commands), `ui/server/src/index.ts` (register crack runner), `ui/server/src/app.ts` (nothing — jobs route already generic)
- Test: `ui/server/src/routes/crack.test.ts`, `tests/unit/crack-cancel.test.ts` (root suite, mirroring seed-recover-cancel.test.ts)

**Interfaces:**
- Consumes: `runCrack`/`CrackInput`/`CrackOutcome`; `crack()`/`CrackOptions`/`CrackResult` (src/crack/engine.ts); `JobRunner`/`JobContext`; `detectWallet` (src/identify/index.ts) for the pre-flight detection check.
- Produces:
  - ADDITIVE: `CrackOutcome.password?: string | null` (set when found); `CrackOptions.shouldCancel?: () => boolean`; `CrackResult.cancelled?: boolean`. CLI passes none of them; CLI behavior unchanged.
  - Job capability `"crack"`: params `{ walletFile: string; profileFile: string; gpu?: boolean; workers?: number }` (zod; walletFile/profileFile resolved within allowed roots; gpu default TRUE to match CLI). Runner: pre-flight `detectWallet` on the wallet file (fail fast with a clean error when confidence ≤ 0.5 or no plugin); `runCrack` with quiet ctx and `shouldCancel: ctx.shouldCancel`; outcome mapping: found → status "found", secret `{ name: "password", value: outcome.password }`, summary `{ found: true, candidatesTested, elapsedMs, throughput, passwordRecovered, mnemonicRecovered, walletType, detected }`; cancelled → "cancelled"; not-found → "not-found"; runner throw → "failed".
  - `manifest.ts`: `CAPABILITY_MANIFEST: { id: string; label: string; mode: "sync" | "job"; endpoint: string }[]` — seed-recover (job) + intake (sync, /api/intake) + identify (sync, /api/sync/identify) + decrypt (sync, /api/sync/decrypt) + crack (job) in Task 4; report (sync, /api/sync/report) + wipe (job) appended in Task 5. `routes/health.ts` serves `/api/commands` as: manifest entries where `mode === "sync"`, PLUS job entries whose id is in `svc.capabilities()` (keeps the M1 dynamic job filtering — the manifest never advertises a job capability that isn't registered).
  - Fallback clause (goal stop rule): if the crack cancel hook proves more than the additive pattern (e.g. the loop can't cleanly break), ship crack WITHOUT cancel (no cancel button for crack jobs in the UI) and report DONE_WITH_CONCERNS — do not restructure the engine.

- [ ] **Step 1: Root cancel test (failing)** — mirror tests/unit/seed-recover-cancel.test.ts against `crack()`: find the cheapest fixture pair in tests/unit/crack-engine.test.ts (fixture wallet + profile), run crack() with a non-matching profile expectation and shouldCancel flipping after first progress; assert cancelled true, found false. Read crack-engine.test.ts for the fixture conventions first. If crack() exposes no progress hook for the test to flip on, use a counter-based shouldCancel (true after N calls of a spy passed via... crack has no onProgress option — check: the engine emits via ProgressRenderer, not a callback. For the TEST, flip the flag on a timer: shouldCancel: () => Date.now() > start + 50 — deterministic enough with a fixture that takes >50ms; or count via maxCandidates... simplest: a shouldCancel that returns true after 200ms wall clock with a fixture that runs longer. Document the choice.)
- [ ] **Step 2: Implement additive src changes** (CrackOptions.shouldCancel, CrackResult.cancelled, loop-top check in crack() exactly like seed-recover; CrackOutcome.password).
- [ ] **Step 3: Adapter + manifest + health route swap + registration.** Adapter test (ui suite): compose app; POST /api/jobs crack with the keplr fixture + the profile that tests/unit/crack-engine.test.ts uses (or a direct-guess profile containing the fixture's password — read how crack-engine.test.ts builds profiles); poll terminal; expect found + secrets reveal returns the password; registry disk grep contains no password words.
- [ ] **Step 4: Gates** — `npm run ui:test && npm run ui:typecheck && npm test && npm run ui:build` all green; root suite 366 + new cancel tests.
- [ ] **Step 5: Commit** — `feat(ui): crack job adapter + capability manifest (+ additive engine cancel hook)`

---

### Task 5: Report + Wipe adapters

**Files:**
- Create: `ui/server/src/adapters/report.ts`, `ui/server/src/adapters/wipe.ts`, `ui/server/src/routes/report.test.ts`, `ui/server/src/routes/wipe.test.ts`
- Modify: `ui/server/src/manifest.ts` (append report + wipe entries), `ui/server/src/app.ts` (mount report route), `ui/server/src/index.ts` (register wipe runner)

**Interfaces:**
- Consumes: `runReport`/`ReportInput2`/`ReportResult`; `runWipe`/`WipeInput`/`WipeResult`; `createQuietContext`; `resolveWithinRoots`.
- Produces:
  - `POST /api/sync/report` body `{ sessionDir?: string; format?: "md" | "pdf"; protectionPassword?: string; walletType?: string; verifiedAddress?: string; status?: "recovered" | "not_recovered" | "in_progress" }` → sessionDir defaults to cfg.sessionDir → `runReport` with quiet ctx → 200 `{ ok, format, markdown, reportLines }` (report markdown is NOT secret — it's the deliverable; protectionPassword masked in any persisted surface — reports aren't persisted by the UI, so nothing to mask) | 400 | 500. Sealed credentials are NOT part of M2 (non-interactive collectSecrets produces unsealed reports; the interactive prompt path never runs server-side) — document in the response as `sealed: false` informational field? NO — keep ReportResult verbatim; the UI copy explains it.
  - `POST /api/sync/wipe-preview` body `{ sessionDir?: string }` → `runWipe({ sessionDir: <resolved>, dryRun: true, ctx })` → 200 `{ result: WipeResult }` (manifest shows what WOULD be shredded).
  - Job capability `"wipe"`: params `{ sessionDir?: string; passes?: number }` → `runWipe({ sessionDir, dryRun: false, passes, ctx })` → outcome: ok → "found"-equivalent terminal... wipe's outcome semantics: use status "found" with summary `{ found: false→NO }` — JobResultSummary.found is boolean; for wipe, "found" is wrong. Decision: wipe job completes with status "found" when the wipe succeeded (summary.note: "wiped N files, M bytes", summary.found: true meaning "operation succeeded" — documented), or "not-found"→NO: use "failed" for errors. Cleaner: summary `{ found: true, note: "wiped <n> files (<bytes> bytes)" }` on success; "failed" on error. Document the found-as-success convention in the adapter's JSDoc (the UI shows the note, not the boolean).
  - Manifest entries appended: `{ id: "report", label: "Generate Report", mode: "sync", endpoint: "/api/sync/report" }`, `{ id: "wipe", label: "Secure Wipe", mode: "job", endpoint: "/api/jobs" }`.
  - Session-dir safety: wipe requires an explicit sessionDir OR defaults to cfg.sessionDir — and REFUSES to wipe anything outside allowed roots; the UI's wipe page defaults to the configured session dir and shows it in the preview. Guard: runWipe on a path outside allowedRoots → 400.

- [ ] **Step 1: Write failing tests** (report: run against a session dir with a checkpoint the M1 era left behind — or a fresh empty dir; assert runReport's actual behavior on an empty dir (read runReport; assert what it does — likely a minimal report) and that format md returns markdown string; wipe-preview on a temp dir with dummy files: dryRun manifest lists them, files still exist; wipe job (via JobService with the runner registered): files gone afterward, summary note present.)
- [ ] **Step 2: Implement** adapters, routes, manifest append, index.ts registration, app mount.
- [ ] **Step 3: Gates** — all green; manifest now lists 6 surfaces (seed-recover, intake, identify, crack, decrypt, report, wipe = 7 entries).
- [ ] **Step 4: Commit** — `feat(ui): report + wipe adapters; manifest complete for M2 surface`

---

### Task 6: Client shell — manifest-driven nav, Dashboard, api client extensions

**Files:**
- Modify: `ui/client/src/api/client.ts` (new endpoint types + fetchers), `ui/client/src/App.tsx` (nav + routing)
- Create: `ui/client/src/pages/DashboardPage.tsx`, `ui/client/src/components/FormShell.tsx`
- Test: build + typecheck gates only (no client unit tests in M2; chrome-devtools verification in Task 9)

**Interfaces:**
- Consumes: `GET /api/commands` (manifest: `{ commands: [{ id, label, mode }] }`), `GET /api/health`, `GET /api/jobs`, `GET /api/jobs/:id`, existing M1 client helpers.
- Produces:
  - api additions: `getManifest()`, `getHealth()`, `getIntakeQuestions()`, `postIntake(answers, name?)`, `listProfiles()`, `postIdentify(file)`, `postDecrypt(input)`, `postReport(input)`, `postWipePreview(sessionDir)`.
  - App shell: left sidebar — Dashboard, Jobs, then one entry per manifest command (label from manifest; click → command page). View state via React state (no router dependency). The Jobs view is M1's JobsPage (retained).
  - DashboardPage: session info card (health: sessionDir, version, uptime), active jobs list (queued/running from /api/jobs, auto-refresh 5s + SSE on selection), recent results (5 newest terminal jobs with status badges), command launcher links (manifest). DOCUMENTED SCOPE NOTE: the spec's "pipeline stage tracker" is deferred — checkpoints are per-wallet CLI artifacts; a cross-stage tracker adds little for single-operator use. Revisit if Shax asks.
  - FormShell: minimal form scaffold (section title, children fields, error banner, submit row) — plain Tailwind, no logic beyond layout.

- [ ] **Step 1: Extend api/client.ts** — types for the new endpoints (mirror server DTOs exactly; secrets-bearing responses typed with `secrets?: {name,value}[]` and callers must treat them as no-store).
- [ ] **Step 2: FormShell + DashboardPage** per the spec above. Dashboard auto-refresh: `useEffect` interval 5s while visible; no SSE here (Jobs page owns SSE).
- [ ] **Step 3: App.tsx shell** — sidebar nav (Dashboard | Jobs | manifest commands), content switch. Keep M1's JobsPage as the Jobs view. Manifest fetched on mount; failure → sidebar shows Dashboard|Jobs only + a warning line.
- [ ] **Step 4: Gates** — `npm run ui:typecheck && npm run ui:build && npm test` (root unchanged) + `npm run ui:test` (35+).
- [ ] **Step 5: Commit** — `feat(ui): manifest-driven nav + dashboard + api client extensions`

---

### Task 7: Pipeline pages — Intake, Identify, Crack

**Files:**
- Create: `ui/client/src/pages/IntakePage.tsx`, `ui/client/src/pages/IdentifyPage.tsx`, `ui/client/src/pages/CrackPage.tsx`
- Modify: `ui/client/src/App.tsx` (wire pages), `ui/client/src/api/client.ts` (as needed by Task 6)

**Page specs (exact fields/endpoints/rendering):**

1. **IntakePage** — on mount `getIntakeQuestions()`; render sections in the response's `categories` order with `title` headers; per question by `type`: `input` → text input (default prefilled), `confirm` → checkbox (default from `default`), `list` → `<select>` from `choices` (default selected); `help` rendered under the `message`. Optional profile-name text field. Submit → `postIntake(answers, name)` → success card: profile path (copyable), reportLines (monospace block), profile token-count summary if present. Validation errors: inline banner.

2. **IdentifyPage** — file path text input (absolute path on the server; hint text: "server-side path — browse via the Jobs page upload area or type it"); submit → `postIdentify(file)` → result card: detected badge, type, confidence (0-1 with label), pluginAvailable badge, version, redactedParams in a `<pre>`, reportLines. Errors: banner.

3. **CrackPage** (exemplar — reuse M1 JobsPage patterns): launcher form — walletFile text input; profile select from `listProfiles()` with a "custom path…" free-text option; gpu checkbox (default checked = CLI default); submit → `POST /api/jobs {capability:"crack", params}` → JobProgress (M1 component; progress events carry candidatesTested/throughput — render whatever the server sends) → cancel button while running (hidden when the Task-4 fallback clause applied) → terminal: found → SecretField reveal (password) + summary (candidatesTested, elapsedMs, throughput, passwordRecovered, mnemonicRecovered) + reportLines; not-found/failed/cancelled → status + summary + error.

- [ ] **Step 1-3:** Implement the three pages per spec; wire into App.tsx nav (manifest entries already exist for intake/identify/crack after Task 4/2).
- [ ] **Step 4: Gates** — typecheck + build + root + ui:test green.
- [ ] **Step 5: Commit** — `feat(ui): intake, identify, crack pages`

---

### Task 8: Pipeline pages — Decrypt, Report, Wipe

**Files:**
- Create: `ui/client/src/pages/DecryptPage.tsx`, `ui/client/src/pages/ReportPage.tsx`, `ui/client/src/pages/WipePage.tsx`
- Modify: `ui/client/src/App.tsx` (wire pages)

**Page specs:**

1. **DecryptPage** — walletFile text input; password input (type=password with a show toggle — typed/pasted by the operator; note: values entered here are request-body secrets, masked in any registry surface via the `password` key); expectedAddress optional text input; submit → `postDecrypt(...)` → result card: ok/confirmed/status/verified badges, verificationDetails, address, and when `secrets` contains the mnemonic → SecretField reveal. Cache-Control no-store noted in a comment (the page must not persist the password anywhere — React state only).

2. **ReportPage** — sessionDir text input (placeholder: server default shown from health), format select (md|pdf), protectionPassword optional masked input (label: "seals recovered credentials into the report; leave blank for an unsealed report"), walletType/verifiedAddress/status optional metadata fields; submit → `postReport(...)` → markdown rendered in a scrollable `<pre>` (M2: no markdown rendering library — YAGNI; styling arrives in M4) + "Download" button (client-side Blob download, filename `report-<timestamp>.md`).

3. **WipePage** — sessionDir text input (prefilled from health's sessionDir); "Preview" → `postWipePreview(sessionDir)` → manifest card (file count, total bytes, file list scrollable, dryRun badge, big warning styling); "Wipe for real" confirm button (double-confirm: a checkbox "I understand this shreds the session directory") → `POST /api/jobs {capability:"wipe", params:{sessionDir}}` → JobProgress → terminal: summary note + manifest. Guard copy: the page shows the sessionDir being wiped prominently so the operator always knows the target.

- [ ] **Step 1-3:** Implement per spec; wire into App.tsx.
- [ ] **Step 4: Gates** — typecheck + build + root + ui:test green.
- [ ] **Step 5: Commit** — `feat(ui): decrypt, report, wipe pages`

---

### Task 9: M2 verification — gates, E2E, chrome-devtools walkthrough

**Files:**
- No new source files expected; verification task (fix-forward small issues it finds, documented)

**Steps:**
- [ ] **Step 1:** `npm test` (root: 366 + M2 root tests, 3 sanctioned), `npm run ui:test`, `npm run ui:typecheck`, `npm run ui:build`, `npm run ui:e2e` — all green.
- [ ] **Step 2:** chrome-devtools walkthrough on the built app (`node ui/server/dist/index.js`): Dashboard renders with session info; Intake form renders the full question bank grouped by category → submit a small profile → success card with profile path; Identify on a repo fixture → result card; Crack the keplr fixture (tests/fixtures/keplr/test-vault.json) with a direct-guess profile containing its password (read tests/unit/crack-engine.test.ts for the fixture's password convention) → live progress → found → reveal password; Decrypt the fixture with that password → confirmed result + mnemonic reveal; Report on a session dir with artifacts → markdown renders + download works; Wipe a TEMP dir (never the real session dir in the walkthrough!) → preview → wipe → manifest. Screenshots to `.ui-session/e2e-shots/` (dashboard.png, intake.png, crack-found.png, decrypt.png, report.png, wipe-preview.png).
- [ ] **Step 3:** Secret-hygiene spot check: after the walkthrough, grep the server log + `.ui-session/ui/jobs/` for the fixture password words — must be absent (registry masks `password`; SSE carries counts only).
- [ ] **Step 4:** Record everything in the report; commit any fix-forward changes.

---

## Milestone exit criteria (M2)

- [ ] All six pipeline commands reachable in the UI with passing smoke checks (Task 9 walkthrough evidence)
- [ ] Root suite green (366 + new root tests / 3 sanctioned / 1 skipped); ui:test, ui:typecheck, ui:build, ui:e2e green
- [ ] Manifest lists 7 command surfaces (seed-recover, intake, identify, crack, decrypt, report, wipe)
- [ ] src/ delta is exactly: CrackOutcome.password, CrackOutcome.cancelled, DecryptResult.mnemonic, CrackOptions.shouldCancel, CrackResult.cancelled, CrackInput.shouldCancel (+ Task 1's runner .catch in ui/) — all additive; CLI untouched (exit criteria corrected at final review: the two CrackInput/CrackOutcome extras are required by Task 4's threading)
- [ ] M1 carry-forwards landed (pipeline .catch guard, clientDir warning, e2e comment+greps, replay-after-done test)
- [ ] No new runtime dependencies

## Execution handoff

Subagent-driven development: fresh implementer per task, task review after each, briefs extracted from this plan. Tasks 1-5 strictly sequential (server contracts build on each other: Task 2's routes mount, Task 3/4/5 adapters follow the same patterns; Task 4's manifest is appended by Task 5). Tasks 6-8 sequential on the client (nav wiring); Task 9 depends on all.

Deferred beyond M2 (not gaps): dashboard pipeline stage-tracker; sealed-credential reports; markdown rendering; fs-browse picker UI; crack cancel fallback if the loop resists; M3 recovery-suite pages; M4 hardening (token auth, parity matrix, docs).
