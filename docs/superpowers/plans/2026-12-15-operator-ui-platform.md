# Operator UI Platform (M1) Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Stand up the operator-UI platform (local Hono server + job registry + SSE progress + secret vault + React client skeleton) with a working vertical slice: seed-recover jobs end-to-end with live progress, cancellation, reveal, and results rendering.

**Architecture:** Approach A from the design spec (`docs/superpowers/specs/2026-12-15-operator-ui-design.md`): a Hono server in `ui/server` imports the existing TypeScript engines in-process; a React+Vite+Tailwind SPA in `ui/client` talks to it over REST + SSE. Long-running work runs as persisted jobs (non-secret metadata on disk, secrets in server memory only). The CLI is untouched.

**Tech Stack:** Hono 4 + @hono/node-server, zod (validation), tsup (server bundle, already a devDep), React 18 + Vite + Tailwind 3 (client), vitest 2 (UI tests via dedicated `ui/vitest.config.ts`), tsx (dev), Node >= 20 (engines field; Ark runs Node 24).

**Spec reference:** `docs/superpowers/specs/2026-12-15-operator-ui-design.md` — sections cited per task. Deviation from spec §13: UI server tests run under a dedicated `ui/vitest.config.ts` (root vitest has no `projects` field in v2), invoked by `npm run ui:test`; the root suite stays byte-identical.

## Global Constraints

- OFFLINE: zero runtime network calls from server or client; no CDN; build-time npm deps only.
- Secrets never on disk (UI layer): job registry files, SSE payloads, server logs, and browser storage carry NO secret values; the only disk carrier of secrets remains the existing report encryption (AES-256-GCM), untouched.
- No CLI behavior changes: `src/` modifications are limited to ADDITIVE optional fields (Task 6's `shouldCancel`/`cancelled`); existing exports, tests, and fixtures unchanged.
- Root suite stays green: `npm test` → 364+ passed, exactly the 3 sanctioned failures (keplr-kdf ENOENT, better-sqlite3 ABI).
- Root tsconfig.json and vitest.config.ts are NOT modified; UI has its own tsconfigs and vitest config.
- TypeScript strict mode everywhere; NodeNext module style in `ui/server` (`.js` import extensions, matching repo convention); repo commit style: conventional commits.
- Port default 4310; session dir default `<repo>/.ui-session` (gitignored); bind 127.0.0.1 by default.
- All new npm deps go in devDependencies (server is bundled by tsup; production dependency list stays identical to the CLI's).

## File Structure

```
ui/
  vitest.config.ts            UI test config (server tests; include ui/server/**/*.test.ts)
  server/
    tsconfig.json              NodeNext + strict; include ui/server/src; rootDir ui/server
    tsup.config.ts              bundle src/index.ts → dist/ui-server.js (esm, node20, bundle deps)
    src/
      index.ts                 entry: loadConfig, createApp, listen (@hono/node-server), static mount
      config.ts                UiConfig + loadConfig (env UI_PORT/UI_HOST/UI_SESSION_DIR/UI_ALLOWED_ROOTS/UI_TOKEN + argv overrides)
      types.ts                 JobRecord, JobStatus, JobResultSummary, JobOutcome, JobContext, JobRunner, shared DTOs
      app.ts                   createApp(cfg, deps) — Hono app factory (testable via app.fetch)
      jobs/registry.ts         JobRegistry — persist/transition/list job records (JSON, atomic writes)
      jobs/broadcaster.ts       SseBroadcaster — per-job event queues + EventSource streams
      jobs/runner.ts            RunnerRegistry + runJob lifecycle (queued→running→terminal) + cancel flags
      secrets/vault.ts          SecretVault — in-memory Map<jobId, Map<name, value>> + mask helpers
      routes/jobs.ts            POST /api/jobs, GET /api/jobs[/:id], GET /api/jobs/:id/events|cancel|secrets
      routes/fs.ts               GET /api/fs, POST /api/upload (allowed-roots guard)
      routes/health.ts           GET /api/health, GET /api/commands
      fs/paths.ts               resolveWithin/allowedRoots path guard + upload writer
      adapters/seed-recover.ts   seed-recover adapter: params schema → recoverSeed → outcome
  client/
    tsconfig.json               Vite app tsconfig (react-jsx, strict)
    vite.config.ts               react plugin; dev proxy /api→127.0.0.1:4310; build outDir dist
    index.html
    tailwind.config.js / postcss.config.js / src/index.css
    src/main.tsx                 app root
    src/api/client.ts             typed fetch wrapper (+ token query param when set)
    src/api/sse.ts                 EventSource hook (useJobEvents)
    src/components/SecretField.tsx mask/reveal/copy
    src/components/JobProgress.tsx  live counters + cancel button
    src/pages/JobsPage.tsx          list + detail (SSE live, cancel, reveal, results table)
src/seed-recover/engine.ts     MODIFY (Task 6): additive shouldCancel option + cancelled result field
scripts/ui-e2e.ts              NEW (Task 8): scripted E2E (boot server, run job, assert SSE + result + hygiene greps)
tests/unit/seed-recover-cancel.test.ts  NEW (Task 6): cancel-hook tests (root suite location — tests engine additive change)
.gitignore                     MODIFY: .ui-session/, ui/client/dist/, ui/server/dist/
package.json                   MODIFY: devDeps + scripts (ui:dev:server, ui:dev:client, ui:build, ui:typecheck, ui:test, ui:e2e, ui:start)
```

Test locations: server tests live beside sources (`ui/server/src/**/*.test.ts`) and run via `npm run ui:test`; the engine cancel-hook test lives in the ROOT suite (`tests/unit/`) because it tests `src/` code.

---

### Task 1: Server scaffold — config, app factory, health/manifest, scripts, deps

Implements spec §3 (repo layout), §5 (health/manifest endpoints), §9 (bind/port/token config), §12 assumptions 1 & 5 (port 4310, `.ui-session`, scripts).

**Files:**
- Create: `ui/server/src/config.ts`, `ui/server/src/types.ts`, `ui/server/src/app.ts`, `ui/server/src/index.ts`, `ui/server/src/routes/health.ts`, `ui/server/tsconfig.json`, `ui/server/tsup.config.ts`, `ui/vitest.config.ts`
- Modify: `package.json` (devDependencies + scripts), `.gitignore`
- Test: `ui/server/src/app.test.ts`

**Interfaces:**
- Consumes: nothing (first task).
- Produces:
  - `UiConfig` interface + `loadConfig(overrides?: Partial<UiConfig>): UiConfig` — fields: `port: number` (default 4310), `host: string` (default "127.0.0.1"), `sessionDir: string` (default `<cwd>/.ui-session`), `allowedRoots: string[]` (default `[os.homedir(), "/tmp"]`), `token?: string`. Env fallbacks: `UI_PORT`, `UI_HOST`, `UI_SESSION_DIR`, `UI_ALLOWED_ROOTS` (colon-separated), `UI_TOKEN`.
  - `createApp(cfg: UiConfig, deps: AppDeps): Hono` — `AppDeps = { jobs: JobRegistry; vault: SecretVault; runners: RunnerRegistry }` (types stubbed in `types.ts` as `unknown`-friendly placeholders until Tasks 2-4 fill them — see types block below); mounts `GET /api/health`, `GET /api/commands`.
  - `GET /api/health` → `{ ok: true, version: string, sessionDir: string, uptimeMs: number }`.
  - `GET /api/commands` → `{ commands: [{ id: string; label: string; mode: "sync" | "job"; } ] }` — initially `[{ id: "seed-recover", label: "Seed Recover", mode: "job" }]` (grows in later plans).
  - npm scripts: `ui:typecheck` = `tsc -p ui/server --noEmit`, `ui:test` = `vitest run --config ui/vitest.config.ts`, `ui:build` = `tsup --config ui/server/tsup.config.ts`, `ui:start` = `node ui/server/dist/ui-server.js`, `ui:dev:server` = `tsx ui/server/src/index.ts`, `ui:dev:client` = `vite --config ui/client/vite.config.ts` (client lands Task 7), `ui:e2e` = `tsx scripts/ui-e2e.ts` (Task 8).
  - devDependencies added now: `hono@^4`, `@hono/node-server@^1`, `zod@^3`. (React/Vite/Tailwind added in Task 7.)

`ui/server/src/types.ts` full content for this task (later tasks EXTEND, never rename):

```ts
export type JobStatus =
  | "queued" | "running" | "found" | "not-found" | "failed" | "cancelled" | "interrupted";

export interface JobProgress {
  examined?: number;
  valid?: number;
  verified?: number;
  elapsedMs?: number;
}

export interface JobResultSummary {
  found: boolean;
  candidatesTested?: number;
  elapsedMs?: number;
  addresses?: string[];
  note?: string;
}

export interface JobRecord {
  jobId: string;
  capability: string;
  status: JobStatus;
  params: Record<string, unknown>;
  createdAt: string;
  updatedAt: string;
  progress?: JobProgress;
  result?: JobResultSummary;
  error?: string;
  secretAvailable: boolean;
}

export interface JobContext {
  jobId: string;
  sessionDir: string;
  emitProgress(p: JobProgress): void;
  emitResult(s: JobResultSummary): void;
  shouldCancel(): boolean;
  signalCancel(): void;
}

export interface JobOutcome {
  status: "found" | "not-found" | "failed" | "cancelled";
  summary: JobResultSummary;
  secret?: { name: string; value: string };
  error?: string;
}

export interface JobRunner {
  capability: string;
  run(ctx: JobContext): Promise<JobOutcome>;
}

export interface UiConfig {
  port: number;
  host: string;
  sessionDir: string;
  allowedRoots: string[];
  token?: string;
}
```

- [ ] **Step 1: Install deps**

Run: `npm install --save-dev hono@^4 @hono/node-server@^1 zod@^3`
Expected: exit 0; `package.json` devDependencies gains the three entries; production dependencies unchanged.

- [ ] **Step 2: Write the failing test**

Create `ui/server/src/app.test.ts`:

```ts
import { describe, expect, it } from "vitest";
import { createApp } from "./app.js";
import type { UiConfig } from "./types.js";
import { mkdtempSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

function testConfig(): UiConfig {
  return {
    port: 4310,
    host: "127.0.0.1",
    sessionDir: mkdtempSync(join(tmpdir(), "ui-test-")),
    allowedRoots: [tmpdir()],
  };
}

describe("GET /api/health", () => {
  it("returns ok with session dir and uptime", async () => {
    const cfg = testConfig();
    const app = createApp(cfg, { jobs: undefined as never, vault: undefined as never, runners: undefined as never });
    const res = await app.request("/api/health");
    expect(res.status).toBe(200);
    const body = await res.json();
    expect(body.ok).toBe(true);
    expect(body.sessionDir).toBe(cfg.sessionDir);
    expect(typeof body.uptimeMs).toBe("number");
  });
});

describe("GET /api/commands", () => {
  it("lists the seed-recover job capability", async () => {
    const app = createApp(testConfig(), { jobs: undefined as never, vault: undefined as never, runners: undefined as never });
    const res = await app.request("/api/commands");
    expect(res.status).toBe(200);
    const body = await res.json();
    expect(body.commands).toEqual([{ id: "seed-recover", label: "Seed Recover", mode: "job" }]);
  });
});
```

(`app.request` is Hono's built-in test fetch — no listening socket, no supertest.)

- [ ] **Step 3: Run test to verify it fails**

Run: `npm run ui:test`
Expected: FAIL — cannot resolve `./app.js` (module not found).

- [ ] **Step 4: Create configs**

`ui/server/tsconfig.json`:

```json
{
  "compilerOptions": {
    "target": "ES2022",
    "module": "NodeNext",
    "moduleResolution": "NodeNext",
    "lib": ["ES2022"],
    "types": ["node"],
    "strict": true,
    "noUncheckedIndexedAccess": true,
    "noUnusedLocals": true,
    "noUnusedParameters": true,
    "esModuleInterop": true,
    "skipLibCheck": true,
    "forceConsistentCasingInFileNames": true,
    "resolveJsonModule": true,
    "outDir": "dist",
    "rootDir": "src"
  },
  "include": ["src/**/*.ts"],
  "exclude": ["node_modules", "dist"]
}
```

`ui/server/tsup.config.ts`:

```ts
import { defineConfig } from "tsup";

export default defineConfig({
  entry: ["ui/server/src/index.ts"],
  format: ["esm"],
  platform: "node",
  target: "node20",
  outDir: "ui/server/dist",
  bundle: true,
  clean: false,
  sourcemap: true,
});
```

Run tsup from repo root (paths above are root-relative).

`ui/vitest.config.ts`:

```ts
import { defineConfig } from "vitest/config";

export default defineConfig({
  test: {
    include: ["ui/server/**/*.test.ts"],
    hookTimeout: 60000,
    testTimeout: 30000,
  },
});
```

- [ ] **Step 5: Write config.ts**

```ts
import { homedir, tmpdir } from "node:os";
import { resolve } from "node:path";
import type { UiConfig } from "./types.js";

const DEFAULT_PORT = 4310;
const DEFAULT_HOST = "127.0.0.1";

export function loadConfig(overrides: Partial<UiConfig> = {}): UiConfig {
  const env = process.env;
  const allowedRoots =
    overrides.allowedRoots ??
    (env.UI_ALLOWED_ROOTS !== undefined
      ? env.UI_ALLOWED_ROOTS.split(":").filter((s) => s.length > 0).map((p) => resolve(p))
      : [homedir(), tmpdir()].map((p) => resolve(p)));
  return {
    port: overrides.port ?? (env.UI_PORT !== undefined ? Number(env.UI_PORT) : DEFAULT_PORT),
    host: overrides.host ?? env.UI_HOST ?? DEFAULT_HOST,
    sessionDir: resolve(overrides.sessionDir ?? env.UI_SESSION_DIR ?? resolve(process.cwd(), ".ui-session")),
    allowedRoots,
    token: overrides.token ?? env.UI_TOKEN,
  };
}
```

- [ ] **Step 6: Write types.ts**

Paste the `types.ts` block from the Interfaces section verbatim.

- [ ] **Step 7: Write app.ts and routes**

`ui/server/src/routes/health.ts`:

```ts
import { Hono } from "hono";
import type { UiConfig } from "../types.js";

export function healthRoutes(cfg: UiConfig, startedAtMs: number): Hono {
  const app = new Hono();
  app.get("/api/health", (c) =>
    c.json({
      ok: true,
      version: "0.1.0",
      sessionDir: cfg.sessionDir,
      uptimeMs: Date.now() - startedAtMs,
    })
  );
  app.get("/api/commands", (c) =>
    c.json({
      commands: [{ id: "seed-recover", label: "Seed Recover", mode: "job" }],
    })
  );
  return app;
}
```

`ui/server/src/app.ts`:

```ts
import { Hono } from "hono";
import { healthRoutes } from "./routes/health.js";
import type { UiConfig } from "./types.js";

// Deps typed loosely until Tasks 2-4 land their modules; app factory wires routes.
export interface AppDeps {
  jobs: unknown; // JobRegistry (Task 2)
  vault: unknown; // SecretVault (Task 4)
  runners: unknown; // RunnerRegistry (Task 3)
}

export function createApp(cfg: UiConfig, _deps: AppDeps, startedAtMs: number = Date.now()): Hono {
  const app = new Hono();
  app.route("/", healthRoutes(cfg, startedAtMs));
  return app;
}
```

`ui/server/src/index.ts`:

```ts
import { serve } from "@hono/node-server";
import { loadConfig } from "./config.js";
import { createApp } from "./app.js";

const cfg = loadConfig();
const app = createApp(cfg, { jobs: undefined as never, vault: undefined as never, runners: undefined as never });

serve({ fetch: app.fetch, port: cfg.port, hostname: cfg.host }, (info) => {
  console.log(`reflexion-recover UI server on http://${info.address}:${info.port} (session: ${cfg.sessionDir})`);
});
```

Note: `_deps` is unused in Task 1 but the parameter exists from the start so Tasks 2-4 only add route mounting (no signature churn). `noUnusedParameters` tolerates the `_` prefix.

- [ ] **Step 8: Add scripts + gitignore entries**

`package.json` scripts (append; existing scripts untouched):

```json
"ui:typecheck": "tsc -p ui/server --noEmit",
"ui:test": "vitest run --config ui/vitest.config.ts",
"ui:build": "tsup --config ui/server/tsup.config.ts",
"ui:start": "node ui/server/dist/ui-server.js",
"ui:dev:server": "tsx ui/server/src/index.ts"
```

`.gitignore` (append):

```
.ui-session/
ui/client/dist/
ui/server/dist/
```

- [ ] **Step 9: Run tests + typecheck**

Run: `npm run ui:test && npm run ui:typecheck && npm test`
Expected: ui:test 2/2 passing; ui:typecheck exit 0; root `npm test` unchanged (364+ passed, 3 sanctioned failures).

- [ ] **Step 10: Commit**

```bash
git add ui/ package.json package-lock.json .gitignore
git commit -m "feat(ui): server scaffold — config, app factory, health/manifest, UI test config"
```

---
### Task 2: Job registry with persistence and secret masking

Implements spec §6 (registry: non-secret metadata, append-per-transition, restart `interrupted`).

**Files:**
- Create: `ui/server/src/jobs/registry.ts`
- Test: `ui/server/src/jobs/registry.test.ts`

**Interfaces:**
- Consumes: `JobRecord`, `JobStatus`, `JobProgress`, `JobResultSummary` from `./types.js` (Task 1).
- Produces:
  - `maskParams(params: Record<string, unknown>): Record<string, unknown>` — values for keys matching `/passphrase|password|mnemonic|secret|phrase|privkey|privatekey/i` become `"***"` (string values masked whole; ARRAY values masked per-element, preserving length — e.g. a `phrase` array becomes `["***", "***", ...]`); nested objects masked recursively; other arrays traversed.
  - `class JobRegistry { constructor(sessionDir: string); create(jobId: string, capability: string, params: Record<string, unknown>): JobRecord; transition(jobId: string, patch: Partial<JobRecord>): JobRecord; get(jobId: string): JobRecord | null; list(): JobRecord[]; markInterruptedOnBoot(): void; }`
  - Storage: `<sessionDir>/ui/jobs/<jobId>.json`; writes are atomic (write `<file>.tmp` then `renameSync`); `list()` sorted by `createdAt` descending; `markInterruptedOnBoot()` flips `queued|running` → `interrupted` with `error: "server restarted"`.
  - `transition` merges the patch over the stored record, refreshes `updatedAt`, and THROWS `unknown job` when jobId is absent.

- [ ] **Step 1: Write the failing test**

Create `ui/server/src/jobs/registry.test.ts`:

```ts
import { describe, expect, it, beforeEach } from "vitest";
import { mkdtempSync, readFileSync, readdirSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { JobRegistry, maskParams } from "./registry.js";

let dir: string;
let reg: JobRegistry;

beforeEach(() => {
  dir = mkdtempSync(join(tmpdir(), "ui-jobs-"));
  reg = new JobRegistry(dir);
});

describe("maskParams", () => {
  it("masks secret-like keys recursively", () => {
    expect(maskParams({ passphrase: "hunter2", phrase: ["fortune", "balcony"], coin: "cosmos", nested: { password: "x", n: 1 }, arr: ["keep", { mnemonic: "twelve words" }] }))
      .toEqual({ passphrase: "***", phrase: ["***", "***"], coin: "cosmos", nested: { password: "***", n: 1 }, arr: ["keep", { mnemonic: "***" }] });
  });
});

describe("JobRegistry", () => {
  it("creates, transitions, persists and reloads records", () => {
    const rec = reg.create("j1", "seed-recover", { passphrase: "hunter2", coin: "cosmos" });
    expect(rec.status).toBe("queued");
    expect(rec.params).toEqual({ passphrase: "***", coin: "cosmos" });
    const done = reg.transition("j1", { status: "found", result: { found: true, candidatesTested: 2048 }, secretAvailable: true });
    expect(done.status).toBe("found");
    const reloaded = new JobRegistry(dir).get("j1");
    expect(reloaded?.status).toBe("found");
    expect(reloaded?.params).toEqual({ passphrase: "***", coin: "cosmos" });
    const onDisk = readFileSync(join(dir, "ui", "jobs", "j1.json"), "utf8");
    expect(onDisk).not.toContain("hunter2");
    expect(readdirSync(join(dir, "ui", "jobs")).filter((f) => f.endsWith(".tmp"))).toHaveLength(0);
  });

  it("throws on transition of unknown job", () => {
    expect(() => reg.transition("nope", { status: "running" })).toThrow(/unknown job/);
  });

  it("lists newest first", async () => {
    reg.create("a", "x", {});
    await new Promise((r) => setTimeout(r, 5));
    reg.create("b", "x", {});
    expect(reg.list().map((r) => r.jobId)).toEqual(["b", "a"]);
  });

  it("marks queued/running jobs interrupted on boot", () => {
    reg.create("j1", "x", {});
    reg.transition("j1", { status: "running" });
    reg.create("j2", "x", {});
    reg.transition("j2", { status: "found", result: { found: true } });
    reg.markInterruptedOnBoot();
    const fresh = new JobRegistry(dir);
    expect(fresh.get("j1")?.status).toBe("interrupted");
    expect(fresh.get("j2")?.status).toBe("found");
  });
});
```

- [ ] **Step 2: Run test to verify it fails**

Run: `npm run ui:test`
Expected: FAIL — cannot resolve `./registry.js`.

- [ ] **Step 3: Write registry.ts**

```ts
import { mkdirSync, readFileSync, renameSync, readdirSync, writeFileSync, existsSync } from "node:fs";
import { join } from "node:path";
import type { JobRecord } from "../types.js";

const SECRET_KEY = /passphrase|password|mnemonic|secret|phrase|privkey|privatekey/i;

export function maskParams(params: Record<string, unknown>): Record<string, unknown> {
  const out: Record<string, unknown> = {};
  for (const [k, v] of Object.entries(params)) {
    if (SECRET_KEY.test(k) && typeof v === "string") out[k] = "***";
    else if (SECRET_KEY.test(k) && Array.isArray(v)) out[k] = v.map(() => "***");
    else if (v !== null && typeof v === "object" && !Array.isArray(v)) out[k] = maskParams(v as Record<string, unknown>);
    else if (Array.isArray(v)) out[k] = v.map((el) => (el !== null && typeof el === "object" ? maskParams(el as Record<string, unknown>) : el));
    else out[k] = v;
  }
  return out;
}

export class JobRegistry {
  private readonly dir: string;
  constructor(sessionDir: string) {
    this.dir = join(sessionDir, "ui", "jobs");
    mkdirSync(this.dir, { recursive: true, mode: 0o700 });
  }
  private file(jobId: string): string { return join(this.dir, `${jobId}.json`); }
  create(jobId: string, capability: string, params: Record<string, unknown>): JobRecord {
    const now = new Date().toISOString();
    const rec: JobRecord = {
      jobId, capability, status: "queued", params: maskParams(params),
      createdAt: now, updatedAt: now, secretAvailable: false,
    };
    this.write(rec);
    return rec;
  }
  transition(jobId: string, patch: Partial<JobRecord>): JobRecord {
    const cur = this.get(jobId);
    if (cur === null) throw new Error(`ui: unknown job ${jobId}`);
    const next: JobRecord = { ...cur, ...patch, jobId: cur.jobId, capability: cur.capability, createdAt: cur.createdAt, updatedAt: new Date().toISOString() };
    this.write(next);
    return next;
  }
  get(jobId: string): JobRecord | null {
    const f = this.file(jobId);
    if (!existsSync(f)) return null;
    return JSON.parse(readFileSync(f, "utf8")) as JobRecord;
  }
  list(): JobRecord[] {
    return readdirSync(this.dir)
      .filter((f) => f.endsWith(".json"))
      .map((f) => JSON.parse(readFileSync(join(this.dir, f), "utf8")) as JobRecord)
      .sort((a, b) => b.createdAt.localeCompare(a.createdAt));
  }
  markInterruptedOnBoot(): void {
    for (const rec of this.list()) {
      if (rec.status === "queued" || rec.status === "running") {
        this.transition(rec.jobId, { status: "interrupted", error: "server restarted" });
      }
    }
  }
  private write(rec: JobRecord): void {
    const f = this.file(rec.jobId);
    const tmp = `${f}.tmp`;
    writeFileSync(tmp, JSON.stringify(rec, null, 2) + "\n", { mode: 0o600 });
    renameSync(tmp, f);
  }
}
```

- [ ] **Step 4: Run tests to verify they pass**

Run: `npm run ui:test`
Expected: registry tests pass (4 `it` blocks + maskParams).

- [ ] **Step 5: Commit**

```bash
git add ui/server/src/jobs/
git commit -m "feat(ui): job registry — atomic JSON persistence, param masking, boot interruption"
```

---

### Task 3: SSE broadcaster + JobService (runner harness, lifecycle, cancel)

Implements spec §5 (jobs API, SSE), §6 (lifecycle, cooperative cancellation).

**Files:**
- Create: `ui/server/src/jobs/broadcaster.ts`, `ui/server/src/jobs/runner.ts`, `ui/server/src/routes/jobs.ts`
- Modify: `ui/server/src/app.ts` (mount jobs routes), `ui/server/src/types.ts` (add `SseEvent`)
- Test: `ui/server/src/jobs/broadcaster.test.ts`, `ui/server/src/jobs/runner.test.ts`

**Interfaces:**
- Consumes: `JobRegistry` (Task 2), `JobRecord`/`JobRunner`/`JobOutcome`/`JobContext`/`JobProgress`/`JobResultSummary` (Task 1).
- Produces:
  - `interface SseEvent { event: string; data: unknown }` (added to types.ts).
  - `class SseBroadcaster { publish(jobId: string, e: SseEvent): void; subscribe(jobId: string, cb: (e: SseEvent) => void): () => void; closed(jobId: string): boolean; }` — publishes after `closed()` are ignored for live delivery; `subscribe` first REPLAYS up to the last 500 buffered events per job (bounded history), then live events; returns an unsubscribe fn. Replay makes late-connecting/reloading clients — and the scripted E2E — race-free.
  - `class JobService { constructor(registry: JobRegistry, broadcaster: SseBroadcaster, sessionDir: string, onSecret?: (jobId: string, s: { name: string; value: string }) => void); register(runner: JobRunner): void; capabilities(): string[]; start(capability: string, params: Record<string, unknown>): JobRecord; cancel(jobId: string): boolean; get(jobId: string): JobRecord | null; list(): JobRecord[]; }`
    - `start` throws `unknown capability` when unregistered; creates the record via registry, registers a canceler, launches the async pipeline (fire-and-forget; `start` returns the QUEUED record immediately).
    - Pipeline: transition → `running`, publish `started`; run `runner.run(ctx)`; `ctx.shouldCancel()` reads the per-job flag set by `cancel()`; engine errors → `failed` outcome with sanitized message (never contains param values); `outcome.secret` → `onSecret(jobId, secret)` when wired; terminal transition carries `result`, `error`, `secretAvailable`; publishes `done`; broadcaster closed for the job.
  - Routes (mounted at app root by Task 1's factory pattern — `app.route("/", jobsRoutes(...))`):
    - `POST /api/jobs` body `{ capability: string; params: Record<string, unknown> }` → 202 `{ job: JobRecord }`; 400 on validation failure (zod), 404 `unknown capability`.
    - `GET /api/jobs` → `{ jobs: JobRecord[] }` (newest first).
    - `GET /api/jobs/:id` → `{ job: JobRecord }` or 404.
    - `POST /api/jobs/:id/cancel` → 200 `{ cancelled: true }`; 409 when job is terminal or unknown-canceler; 404 unknown job.
    - `GET /api/jobs/:id/events` → SSE stream (`text/event-stream`, `Cache-Control: no-store`, `Connection: keep-alive`): frames `event: <name>\ndata: <json>\n\n` for `started|progress|result|done|closed`; stream ends after `done`+`closed`.
  - npm script check: none new.

- [ ] **Step 1: Write broadcaster test (failing)**

Create `ui/server/src/jobs/broadcaster.test.ts`:

```ts
import { describe, expect, it } from "vitest";
import { SseBroadcaster } from "./broadcaster.js";

describe("SseBroadcaster", () => {
  it("delivers published events to subscribers in order", () => {
    const b = new SseBroadcaster();
    const seen: string[] = [];
    b.subscribe("j1", (e) => seen.push(e.event));
    b.publish("j1", { event: "progress", data: { n: 1 } });
    b.publish("j1", { event: "done", data: {} });
    expect(seen).toEqual(["progress", "done"]);
  });
  it("unsubscribe stops delivery; unknown-job publishes are no-ops", () => {
    const b = new SseBroadcaster();
    const seen: string[] = [];
    const off = b.subscribe("j1", (e) => seen.push(e.event));
    off();
    b.publish("j1", { event: "progress", data: {} });
    b.publish("other", { event: "progress", data: {} });
    expect(seen).toEqual([]);
    expect(b.closed("j1")).toBe(false);
  });
  it("replays buffered history to late subscribers", () => {
    const b = new SseBroadcaster();
    b.publish("j1", { event: "started", data: {} });
    b.publish("j1", { event: "progress", data: { n: 1 } });
    const seen: string[] = [];
    b.subscribe("j1", (e) => seen.push(e.event));
    expect(seen).toEqual(["started", "progress"]);
  });
});
```

- [ ] **Step 2: Run to verify failure** — `npm run ui:test` → FAIL (cannot resolve `./broadcaster.js`).

- [ ] **Step 3: Write broadcaster.ts**

```ts
export interface SseEvent {
  event: string;
  data: unknown;
}

export class SseBroadcaster {
  private readonly listeners = new Map<string, Set<(e: SseEvent) => void>>();
  private readonly closedJobs = new Set<string>();
  private readonly history = new Map<string, SseEvent[]>();

  publish(jobId: string, e: SseEvent): void {
    const h = this.history.get(jobId) ?? [];
    h.push(e);
    if (h.length > MAX_HISTORY) h.splice(0, h.length - MAX_HISTORY);
    this.history.set(jobId, h);
    if (this.closedJobs.has(jobId)) return;
    for (const cb of this.listeners.get(jobId) ?? []) cb(e);
  }
  subscribe(jobId: string, cb: (e: SseEvent) => void): () => void {
    // Replay buffered events first: a client that connects late (or reloads
    // mid-job) still receives the full event history. This also makes the
    // scripted E2E race-free — a subscribe that lands after the job started
    // still receives every event from the beginning.
    for (const e of this.history.get(jobId) ?? []) cb(e);
    let set = this.listeners.get(jobId);
    if (set === undefined) { set = new Set(); this.listeners.set(jobId, set); }
    set.add(cb);
    return () => { set?.delete(cb); };
  }
  close(jobId: string): void {
    this.closedJobs.add(jobId);
    this.listeners.delete(jobId);
  }
  closed(jobId: string): boolean { return this.closedJobs.has(jobId); }
}

const MAX_HISTORY = 500;

export function encodeSse(e: SseEvent): string {
  return `event: ${e.event}\ndata: ${JSON.stringify(e.data)}\n\n`;
}
```

- [ ] **Step 4: Write runner (JobService) test (failing)**

Create `ui/server/src/jobs/runner.test.ts`:

```ts
import { describe, expect, it, beforeEach } from "vitest";
import { mkdtempSync, readFileSync, readdirSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { JobRegistry } from "./registry.js";
import { SseBroadcaster } from "./broadcaster.js";
import { JobService } from "./runner.js";
import type { JobContext, JobOutcome, JobRunner } from "../types.js";

let dir: string;
let reg: JobRegistry;
let svc: JobService;

beforeEach(() => {
  dir = mkdtempSync(join(tmpdir(), "ui-run-"));
  reg = new JobRegistry(dir);
  const b = new SseBroadcaster();
  b.subscribe("x", () => undefined);
  svc = new JobService(reg, b, dir, () => undefined);
});

function echoRunner(): JobRunner {
  return {
    capability: "echo",
    async run(ctx: JobContext): Promise<JobOutcome> {
      ctx.emitProgress({ examined: 1, valid: 1, verified: 1, elapsedMs: 5 });
      ctx.emitResult({ found: true, note: "echo" });
      return { status: "found", summary: { found: true, note: "echo" }, secret: { name: "password", value: "hunter2" } };
    },
  };
}

describe("JobService", () => {
  it("runs a job to a terminal state, persisting non-secret records", async () => {
    svc.register(echoRunner());
    const rec = svc.start("echo", { passphrase: "hunter2" });
    expect(rec.status).toBe("queued");
    await vi.waitFor(() => expect(reg.get(rec.jobId)?.status).toBe("found"));
    const onDisk = readFileSync(join(dir, "ui", "jobs", `${rec.jobId}.json`), "utf8");
    expect(onDisk).not.toContain("hunter2");
    expect(readdirSync(join(dir, "ui", "jobs")).filter((f) => f.endsWith(".tmp"))).toHaveLength(0);
  });

  it("routes secrets to onSecret, never to the registry", async () => {
    let got: { name: string; value: string } | undefined;
    svc = new JobService(reg, new SseBroadcaster(), dir, (_id, s) => { got = s; });
    svc.register(echoRunner());
    const rec = svc.start("echo", {});
    await vi.waitFor(() => expect(reg.get(rec.jobId)?.secretAvailable).toBe(true));
    expect(got).toEqual({ name: "password", value: "hunter2" });
    expect(readFileSync(join(dir, "ui", "jobs", `${rec.jobId}.json`), "utf8")).not.toContain("hunter2");
  });

  it("fails with a sanitized message when the runner throws", async () => {
    svc.register({ capability: "boom", async run(): Promise<JobOutcome> { throw new Error("engine blew up"); } });
    const rec = svc.start("boom", { passphrase: "hunter2" });
    await vi.waitFor(() => expect(reg.get(rec.jobId)?.status).toBe("failed"));
    expect(reg.get(rec.jobId)?.error).toContain("engine blew up");
  });

  it("cancels cooperatively via ctx.shouldCancel", async () => {
    svc.register({
      capability: "canceller",
      async run(ctx: JobContext): Promise<JobOutcome> {
        for (;;) {
          if (ctx.shouldCancel()) return { status: "cancelled", summary: { found: false, note: "cancelled" } };
          await new Promise((r) => setTimeout(r, 5));
        }
      },
    });
    const rec = svc.start("canceller", {});
    await new Promise((r) => setTimeout(r, 20));
    expect(svc.cancel(rec.jobId)).toBe(true);
    await vi.waitFor(() => expect(reg.get(rec.jobId)?.status).toBe("cancelled"));
  });

  it("start throws for unknown capability; cancel returns false for unknown job", () => {
    expect(() => svc.start("nope", {})).toThrow(/unknown capability/);
    expect(svc.cancel("nope")).toBe(false);
  });
});
```

Add `import { vi } from "vitest";` at the top (vi.waitFor).

- [ ] **Step 5: Run to verify failure** — `npm run ui:test` → FAIL (cannot resolve `./runner.js`).

- [ ] **Step 6: Write runner.ts (JobService)**

```ts
import { randomUUID } from "node:crypto";
import type { JobContext, JobOutcome, JobProgress, JobRecord, JobResultSummary, JobRunner } from "../types.js";
import type { JobRegistry } from "./registry.js";
import type { SseBroadcaster } from "./broadcaster.js";

export class JobService {
  private readonly runners = new Map<string, JobRunner>();
  private readonly cancelers = new Map<string, () => void>();

  constructor(
    private readonly registry: JobRegistry,
    private readonly broadcaster: SseBroadcaster,
    private readonly sessionDir: string,
    private readonly onSecret?: (jobId: string, s: { name: string; value: string }) => void
  ) {}

  register(runner: JobRunner): void { this.runners.set(runner.capability, runner); }
  capabilities(): string[] { return [...this.runners.keys()]; }
  get(jobId: string): JobRecord | null { return this.registry.get(jobId); }
  list(): JobRecord[] { return this.registry.list(); }

  cancel(jobId: string): boolean {
    const c = this.cancelers.get(jobId);
    if (c === undefined) return false;
    c();
    return true;
  }

  start(capability: string, params: Record<string, unknown>): JobRecord {
    const runner = this.runners.get(capability);
    if (runner === undefined) throw new Error(`ui: unknown capability "${capability}"`);
    const jobId = randomUUID();
    let record = this.registry.create(jobId, capability, params);
    let cancelled = false;
    this.cancelers.set(jobId, () => { cancelled = true; });

    const ctx: JobContext = {
      jobId,
      sessionDir: this.sessionDir,
      emitProgress: (p: JobProgress) => {
        record = this.registry.transition(jobId, { progress: p });
        this.broadcaster.publish(jobId, { event: "progress", data: p });
      },
      emitResult: (s: JobResultSummary) => { this.broadcaster.publish(jobId, { event: "result", data: s }); },
      shouldCancel: () => cancelled,
      signalCancel: () => { cancelled = true; },
    };

    void this.pipeline(runner, jobId, ctx);
    return record;
  }

  private async pipeline(runner: JobRunner, jobId: string, ctx: JobContext): Promise<void> {
    let record = this.registry.transition(jobId, { status: "running" });
    this.broadcaster.publish(jobId, { event: "started", data: { jobId, capability: record.capability } });
    let outcome: JobOutcome;
    try {
      outcome = await runner.run(ctx);
    } catch (err) {
      outcome = { status: "failed", summary: { found: false }, error: err instanceof Error ? err.message : String(err) };
    }
    if (outcome.secret !== undefined) this.onSecret?.(jobId, outcome.secret);
    record = this.registry.transition(jobId, {
      status: outcome.status,
      result: outcome.summary,
      error: outcome.error,
      secretAvailable: outcome.secret !== undefined,
    });
    this.broadcaster.publish(jobId, { event: "done", data: { jobId, status: record.status } });
    this.broadcaster.close(jobId);
    this.cancelers.delete(jobId);
  }
}
```

- [ ] **Step 7: Write routes/jobs.ts**

```ts
import { Hono } from "hono";
import { z } from "zod";
import type { JobService } from "../jobs/runner.js";
import { SseBroadcaster, encodeSse, type SseEvent } from "../jobs/broadcaster.js";
import type { UiConfig } from "../types.js";

const startSchema = z.object({
  capability: z.string().min(1),
  params: z.record(z.unknown()).default({}),
});

export function jobsRoutes(svc: JobService, broadcaster: SseBroadcaster, _cfg: UiConfig): Hono {
  const app = new Hono();

  app.post("/api/jobs", async (c) => {
    const body = await c.req.json().catch(() => null);
    const parsed = startSchema.safeParse(body);
    if (!parsed.success) return c.json({ error: { code: "bad-request", message: parsed.error.message } }, 400);
    try {
      const rec = svc.start(parsed.data.capability, parsed.data.params);
      return c.json({ job: rec }, 202);
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      const status = msg.includes("unknown capability") ? 404 : 500;
      return c.json({ error: { code: status === 404 ? "unknown-capability" : "internal", message: msg } }, status);
    }
  });

  app.get("/api/jobs", (c) => c.json({ jobs: svc.list() }));

  app.get("/api/jobs/:id", (c) => {
    const job = svc.get(c.req.param("id"));
    if (job === null) return c.json({ error: { code: "not-found", message: "unknown job" } }, 404);
    return c.json({ job });
  });

  app.post("/api/jobs/:id/cancel", (c) => {
    const id = c.req.param("id");
    if (svc.get(id) === null) return c.json({ error: { code: "not-found", message: "unknown job" } }, 404);
    const ok = svc.cancel(id);
    if (!ok) return c.json({ error: { code: "conflict", message: "job is terminal" } }, 409);
    return c.json({ cancelled: true });
  });

  app.get("/api/jobs/:id/events", (c) => {
    const id = c.req.param("id");
    const stream = new ReadableStream<Uint8Array>({
      start(controller) {
        const enc = new TextEncoder();
        const off = broadcaster.subscribe(id, (e: SseEvent) => {
          controller.enqueue(enc.encode(encodeSse(e)));
          if (e.event === "done" || e.event === "closed") {
            off();
            controller.close();
          }
        });
        c.req.raw.signal.addEventListener("abort", () => { off(); controller.close(); });
      },
    });
    return new Response(stream, {
      headers: {
        "Content-Type": "text/event-stream",
        "Cache-Control": "no-store",
        Connection: "keep-alive",
      },
    });
  });

  return app;
}
```

- [ ] **Step 8: Add SseEvent to types.ts** (route mounting happens in Task 4)

In `types.ts` add:

```ts
export interface SseEvent {
  event: string;
  data: unknown;
}
```

`routes/jobs.ts` is created here but NOT mounted yet: Task 4 finalizes `AppDeps` (`{ jobsService, broadcaster, vault }`) and mounts the health+jobs+secrets routes in one pass, and constructs the full `index.ts` composition (registry → markInterruptedOnBoot → broadcaster → vault → JobService(onSecret→vault)). This task's tests exercise the broadcaster and JobService directly, not HTTP routes.

- [ ] **Step 9: Run tests + typecheck + root suite**

Run: `npm run ui:test && npm run ui:typecheck && npm test`
Expected: ui tests pass (broadcaster 2 + runner 5); typecheck clean; root suite unchanged.

- [ ] **Step 10: Commit**

```bash
git add ui/server/src/ package-lock.json
git commit -m "feat(ui): SSE broadcaster + JobService lifecycle with cooperative cancel"
```

---

### Task 4: Secret vault + reveal endpoint + app composition

Implements spec §7 (secrets lifecycle: memory-only, reveal, 410 after restart).

**Files:**
- Create: `ui/server/src/secrets/vault.ts`, `ui/server/src/routes/secrets.ts`
- Modify: `ui/server/src/app.ts` (final composition: health + jobs + secrets routes), `ui/server/src/index.ts` (wire registry→service→vault with `markInterruptedOnBoot`), `ui/server/src/routes/health.ts` (manifest reads `JobService.capabilities()` instead of the hardcoded list)
- Test: `ui/server/src/secrets/vault.test.ts`, `ui/server/src/routes/secrets.test.ts`

**Interfaces:**
- Consumes: `JobService`/`JobRegistry`/`SseBroadcaster` (Tasks 2-3).
- Produces:
  - `class SecretVault { set(jobId: string, name: string, value: string): void; get(jobId: string, name: string): string | undefined; listNames(jobId: string): string[]; delete(jobId: string): void; }` — pure in-memory `Map<string, Map<string, string>>`; zero disk I/O by construction.
  - `GET /api/jobs/:id/secrets` → 200 `{ secrets: [{ name, value }] }` with `Cache-Control: no-store`; 404 unknown job; 410 `{ error: { code: "secret-gone", message: ... } }` when the job produced no secret or the server restarted after the job ran (vault empty for a terminal job).
  - `AppDeps` final shape: `{ jobsService: JobService; broadcaster: SseBroadcaster; vault: SecretVault; cfg: UiConfig }` — `createApp(cfg, deps)` mounts health/jobs/secrets routes.
  - `index.ts` composition order: `loadConfig` → `new JobRegistry(cfg.sessionDir)` → `registry.markInterruptedOnBoot()` → `new SseBroadcaster()` → `new SecretVault()` → `new JobService(registry, broadcaster, cfg.sessionDir, (jobId, s) => vault.set(jobId, s.name, s.value))` → `createApp` → `serve`.
  - `/api/commands` manifest: `{ commands: svc.capabilities().map(id => ({ id, label: id, mode: "job" })) }` (labels humanized in a later plan; sync capabilities added there too).

- [ ] **Step 1: Write vault test (failing)**

Create `ui/server/src/secrets/vault.test.ts`:

```ts
import { describe, expect, it } from "vitest";
import { SecretVault } from "./vault.js";

describe("SecretVault", () => {
  it("stores, lists, and deletes secrets in memory", () => {
    const v = new SecretVault();
    v.set("j1", "mnemonic", "fortune balcony kiss");
    expect(v.get("j1", "mnemonic")).toBe("fortune balcony kiss");
    expect(v.listNames("j1")).toEqual(["mnemonic"]);
    v.delete("j1");
    expect(v.get("j1", "mnemonic")).toBeUndefined();
    expect(v.listNames("j1")).toEqual([]);
  });
  it("isolates jobs from each other", () => {
    const v = new SecretVault();
    v.set("j1", "password", "a");
    v.set("j2", "password", "b");
    expect(v.get("j1", "password")).toBe("a");
    expect(v.get("j2", "password")).toBe("b");
  });
});
```

- [ ] **Step 2: Run to verify failure** — `npm run ui:test` → FAIL (cannot resolve `./vault.js`).

- [ ] **Step 3: Write vault.ts**

```ts
export class SecretVault {
  private readonly store = new Map<string, Map<string, string>>();

  set(jobId: string, name: string, value: string): void {
    let m = this.store.get(jobId);
    if (m === undefined) { m = new Map(); this.store.set(jobId, m); }
    m.set(name, value);
  }
  get(jobId: string, name: string): string | undefined {
    return this.store.get(jobId)?.get(name);
  }
  listNames(jobId: string): string[] {
    return [...(this.store.get(jobId)?.keys() ?? [])];
  }
  delete(jobId: string): void {
    this.store.delete(jobId);
  }
}
```

- [ ] **Step 4: Write routes/secrets.ts + integration test (failing → passing)**

Create `ui/server/src/routes/secrets.ts`:

```ts
import { Hono } from "hono";
import type { SecretVault } from "../secrets/vault.js";
import type { JobService } from "../jobs/runner.js";

export function secretsRoutes(svc: JobService, vault: SecretVault): Hono {
  const app = new Hono();
  app.get("/api/jobs/:id/secrets", (c) => {
    const id = c.req.param("id");
    const job = svc.get(id);
    if (job === null) return c.json({ error: { code: "not-found", message: "unknown job" } }, 404);
    const names = vault.listNames(id);
    if (names.length === 0) {
      return c.json(
        { error: { code: "secret-gone", message: "no secret stored for this job (none produced, or server restarted)" } },
        410
      );
    }
    c.header("Cache-Control", "no-store");
    return c.json({ secrets: names.map((name) => ({ name, value: vault.get(id, name) ?? "" })) });
  });
  return app;
}
```

Create `ui/server/src/routes/secrets.test.ts` — integration through the real composition (echo runner producing a secret):

```ts
import { describe, expect, it } from "vitest";
import { mkdtempSync, readFileSync, readdirSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { createApp } from "../app.js";
import { loadConfig } from "../config.js";
import { JobRegistry } from "../jobs/registry.js";
import { SseBroadcaster } from "../jobs/broadcaster.js";
import { JobService } from "../jobs/runner.js";
import { SecretVault } from "../secrets/vault.js";
import type { JobContext, JobOutcome } from "../types.js";

function echoRunner(secret?: { name: string; value: string }) {
  return {
    capability: "echo",
    async run(_ctx: JobContext): Promise<JobOutcome> {
      return { status: "found" as const, summary: { found: true }, ...(secret !== undefined ? { secret } : {}) };
    },
  };
}

function compose(secret?: { name: string; value: string }) {
  const cfg = loadConfig({ sessionDir: mkdtempSync(join(tmpdir(), "ui-sec-")) });
  const registry = new JobRegistry(cfg.sessionDir);
  const broadcaster = new SseBroadcaster();
  const vault = new SecretVault();
  const svc = new JobService(registry, broadcaster, cfg.sessionDir, (id, s) => vault.set(id, s.name, s.value));
  svc.register(echoRunner(secret));
  const app = createApp(cfg, { jobsService: svc, broadcaster, vault });
  return { app, cfg, registry, svc };
}

async function runToTerminal(svc: JobService, jobId: string): Promise<void> {
  for (let i = 0; i < 200; i++) {
    const rec = svc.get(jobId);
    if (rec !== null && ["found", "not-found", "failed", "cancelled"].includes(rec.status)) return;
    await new Promise((r) => setTimeout(r, 10));
  }
  throw new Error("job never reached terminal state");
}

describe("reveal endpoint", () => {
  it("returns the stored secret with no-store and keeps it off disk", async () => {
    const { app, cfg, svc } = compose({ name: "password", value: "hunter2" });
    const start = await app.request("/api/jobs", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ capability: "echo", params: { passphrase: "input-pw" } }),
    });
    expect(start.status).toBe(202);
    const { job } = (await start.json()) as { job: { jobId: string } };
    await runToTerminal(svc, job.jobId);
    const res = await app.request(`/api/jobs/${job.jobId}/secrets`);
    expect(res.status).toBe(200);
    expect(res.headers.get("Cache-Control")).toBe("no-store");
    expect(await res.json()).toEqual({ secrets: [{ name: "password", value: "hunter2" }] });
    const disk = readFileSync(join(cfg.sessionDir, "ui", "jobs", `${job.jobId}.json`), "utf8");
    expect(disk).not.toContain("hunter2");
    expect(disk).not.toContain("input-pw");
    expect(readdirSync(join(cfg.sessionDir, "ui", "jobs")).filter((f) => f.endsWith(".tmp"))).toHaveLength(0);
  });

  it("410s when the job produced no secret", async () => {
    const { app, svc } = compose(undefined);
    const start = await app.request("/api/jobs", {
      method: "POST", headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ capability: "echo", params: {} }),
    });
    const { job } = (await start.json()) as { job: { jobId: string } };
    await runToTerminal(svc, job.jobId);
    const res = await app.request(`/api/jobs/${job.jobId}/secrets`);
    expect(res.status).toBe(410);
  });

  it("404s for unknown jobs", async () => {
    const { app } = compose(undefined);
    const res = await app.request("/api/jobs/nope/secrets");
    expect(res.status).toBe(404);
  });
});
```

(Keep ONE composition per test: its `svc` for polling, its `app` for fetches, its `cfg.sessionDir` for disk assertions.)

- [ ] **Step 5: Finalize app.ts + index.ts + health manifest**

`app.ts` (full replacement of Task 1's version):

```ts
import { Hono } from "hono";
import { healthRoutes } from "./routes/health.js";
import { jobsRoutes } from "./routes/jobs.js";
import { secretsRoutes } from "./routes/secrets.js";
import type { JobService } from "./jobs/runner.js";
import type { SseBroadcaster } from "./jobs/broadcaster.js";
import type { SecretVault } from "./secrets/vault.js";
import type { UiConfig } from "./types.js";

export interface AppDeps {
  jobsService: JobService;
  broadcaster: SseBroadcaster;
  vault: SecretVault;
}

export function createApp(cfg: UiConfig, deps: AppDeps, startedAtMs: number = Date.now()): Hono {
  const app = new Hono();
  app.route("/", healthRoutes(cfg, deps.jobsService, startedAtMs));
  app.route("/", jobsRoutes(deps.jobsService, deps.broadcaster, cfg));
  app.route("/", secretsRoutes(deps.jobsService, deps.vault));
  return app;
}
```

`routes/health.ts` — change the signature to `healthRoutes(cfg: UiConfig, svc: JobService, startedAtMs: number)` and the `/api/commands` handler to:

```ts
  app.get("/api/commands", (c) =>
    c.json({
      commands: svc.capabilities().map((id) => ({ id, label: id, mode: "job" as const })),
    })
  );
```

Update `ui/server/src/app.test.ts` accordingly (construct minimal deps: registry+broadcaster+service+vault in the test file, or import the composition helper — simplest: build the same composition inline in app.test.ts and drop the `undefined as never` casts).

`index.ts` composition per the Produces block above.

- [ ] **Step 6: Run tests + typecheck + root suite**

Run: `npm run ui:test && npm run ui:typecheck && npm test`
Expected: all green; root unchanged.

- [ ] **Step 7: Commit**

```bash
git add ui/server/src/
git commit -m "feat(ui): secret vault, reveal endpoint (no-store, 410-after-restart), full app composition"
```

---

### Task 5: Filesystem browse + upload (allowed roots)

Implements spec §8 (server-side paths primary; uploads small; traversal-safe).

**Files:**
- Create: `ui/server/src/fs/paths.ts`, `ui/server/src/routes/fs.ts`
- Modify: `ui/server/src/app.ts` (mount fs routes)
- Test: `ui/server/src/fs/paths.test.ts`, `ui/server/src/routes/fs.test.ts`

**Interfaces:**
- Consumes: `UiConfig.allowedRoots`, `UiConfig.sessionDir` (Tasks 1).
- Produces:
  - `resolveWithinRoots(allowedRoots: string[], input: string): { ok: true; path: string } | { ok: false; reason: string }` — resolves `input` against `allowedRoots[0]` when relative-to-root shorthand is used? NO — keep it strict: `input` must be absolute OR relative to the FIRST allowed root; after `resolve()`+normalize, the path must equal or sit under some allowed root (boundary check uses `p === root || p.startsWith(root + sep)` — no `startsWith(root)` prefix-collision bug); returns `{ ok:false, reason }` otherwise. Symlinks are NOT resolved in v1 (documented; `realpath` comparison deferred).
  - `listDir(path: string): { ok: true; path: string; entries: { name: string; path: string; kind: "dir" | "file"; size: number }[] } | { ok: false; reason: string }` — entries sorted dirs-first then name; ENOENT → reason "not-found"; EACCES → "permission-denied".
  - `writeUpload(sessionDir: string, relPath: string, base64Data: string): { ok: true; path: string; bytes: number } | { ok: false; reason: string }` — target `<sessionDir>/uploads/`; `relPath` guard: no leading `/`, no `..` segments, no control chars; created with mode 0600; parent dirs 0700; max 50 MB decoded (reason "too-large").
  - Routes: `GET /api/fs?path=<abs-or-relative>` → 200 `{ path, entries }` | 400 `{ error: { code: "outside-roots" | "bad-request", message } }` | 404 `{ error: { code, message: "not-found" } }`; `POST /api/upload` body `{ relPath: string; base64: string }` → 200 `{ path, bytes }` | 400 | 413.

- [ ] **Step 1: Write paths tests (failing)**

Create `ui/server/src/fs/paths.test.ts`:

```ts
import { describe, expect, it, beforeEach } from "vitest";
import { mkdtempSync, mkdirSync, writeFileSync, statSync, existsSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { resolveWithinRoots, listDir, writeUpload } from "./paths.js";

let root: string;

beforeEach(() => {
  root = mkdtempSync(join(tmpdir(), "ui-fs-"));
  mkdirSync(join(root, "sub"), { recursive: true });
  writeFileSync(join(root, "sub", "a.txt"), "hello");
});

describe("resolveWithinRoots", () => {
  it("accepts paths under a root", () => {
    expect(resolveWithinRoots([root], join(root, "sub")).ok).toBe(true);
    expect(resolveWithinRoots([root], root).ok).toBe(true);
  });
  it("rejects traversal outside roots", () => {
    const r = resolveWithinRoots([root], join(root, "..", "..", "etc"));
    expect(r.ok).toBe(false);
  });
  it("rejects prefix-collision siblings (no boundary bypass)", () => {
    const sibling = `${root}-evil`;
    mkdirSync(sibling, { recursive: true });
    const r = resolveWithinRoots([root], sibling);
    expect(r.ok).toBe(false);
  });
});

describe("listDir", () => {
  it("lists entries dirs-first, then name", () => {
    const res = listDir(root);
    expect(res.ok).toBe(true);
    if (res.ok) expect(res.entries.map((e) => e.name)[0]).toBe("sub");
  });
  it("reports not-found and permission-denied reasons", () => {
    expect(listDir(join(root, "missing")).ok).toBe(false);
  });
});

describe("writeUpload", () => {
  it("writes 0600 under sessionDir/uploads", () => {
    const res = writeUpload(root, "profiles/p.json", Buffer.from("{}").toString("base64"));
    expect(res.ok).toBe(true);
    if (res.ok) {
      expect(existsSync(res.path)).toBe(true);
      expect(statSync(res.path).mode & 0o777).toBe(0o600);
      expect(res.bytes).toBe(2);
    }
  });
  it("rejects relPath traversal and oversized payloads", () => {
    expect(writeUpload(root, "../escape", "eHl6").ok).toBe(false);
    expect(writeUpload(root, "/abs", "eHl6").ok).toBe(false);
    const big = "A".repeat(51 * 1024 * 1024);
    expect(writeUpload(root, "big.bin", big).ok).toBe(false);
  });
});
```

- [ ] **Step 2: Run to verify failure** — `npm run ui:test` → FAIL (cannot resolve `./paths.js`).

- [ ] **Step 3: Write paths.ts**

```ts
import { mkdirSync, readdirSync, statSync, writeFileSync } from "node:fs";
import { isAbsolute, join, resolve, sep } from "node:path";

const MAX_UPLOAD_BYTES = 50 * 1024 * 1024;

export type ResolveResult =
  | { ok: true; path: string }
  | { ok: false; reason: string };

export function resolveWithinRoots(allowedRoots: string[], input: string): ResolveResult {
  if (input.trim().length === 0) return { ok: false, reason: "empty-path" };
  const first = allowedRoots[0];
  const resolved = resolve(isAbsolute(input) ? input : join(first ?? "/", input));
  const within = allowedRoots.some((r) => {
    const root = resolve(r);
    return resolved === root || resolved.startsWith(root + sep);
  });
  if (!within) return { ok: false, reason: "outside-roots" };
  return { ok: true, path: resolved };
}

export type ListResult =
  | { ok: true; path: string; entries: { name: string; path: string; kind: "dir" | "file"; size: number }[] }
  | { ok: false; reason: string };

export function listDir(path: string): ListResult {
  try {
    const entries = readdirSync(path, { withFileTypes: true })
      .map((e) => {
        const full = join(path, e.name);
        let size = 0;
        try { size = statSync(full).size; } catch { size = 0; }
        return { name: e.name, path: full, kind: (e.isDirectory() ? "dir" : "file") as "dir" | "file", size };
      })
      .sort((a, b) => (a.kind === b.kind ? a.name.localeCompare(b.name) : a.kind === "dir" ? -1 : 1));
    return { ok: true, path, entries };
  } catch (err) {
    const code = (err as NodeJS.ErrnoException).code;
    if (code === "ENOENT") return { ok: false, reason: "not-found" };
    if (code === "EACCES" || code === "EPERM") return { ok: false, reason: "permission-denied" };
    return { ok: false, reason: code ?? "unreadable" };
  }
}

export type UploadResult =
  | { ok: true; path: string; bytes: number }
  | { ok: false; reason: string };

export function writeUpload(sessionDir: string, relPath: string, base64Data: string): UploadResult {
  if (relPath.startsWith("/") || relPath.split("/").includes("..") || /[\x00-\x1f]/.test(relPath)) {
    return { ok: false, reason: "bad-relpath" };
  }
  let buf: Buffer;
  try {
    buf = Buffer.from(base64Data, "base64");
  } catch {
    return { ok: false, reason: "bad-base64" };
  }
  if (buf.length > MAX_UPLOAD_BYTES) return { ok: false, reason: "too-large" };
  const target = join(sessionDir, "uploads", relPath);
  mkdirSync(join(target, ".."), { recursive: true, mode: 0o700 });
  writeFileSync(target, buf, { mode: 0o600 });
  return { ok: true, path: target, bytes: buf.length };
}
```

- [ ] **Step 4: Write routes/fs.ts + route test, mount in app.ts**

`ui/server/src/routes/fs.ts`:

```ts
import { Hono } from "hono";
import { z } from "zod";
import type { UiConfig } from "../types.js";
import { listDir, resolveWithinRoots, writeUpload } from "../fs/paths.js";

const uploadSchema = z.object({ relPath: z.string().min(1), base64: z.string() });

export function fsRoutes(cfg: UiConfig): Hono {
  const app = new Hono();

  app.get("/api/fs", (c) => {
    const raw = c.req.query("path");
    if (raw === undefined) return c.json({ error: { code: "bad-request", message: "missing ?path=" } }, 400);
    const resolved = resolveWithinRoots(cfg.allowedRoots, raw);
    if (!resolved.ok) return c.json({ error: { code: resolved.reason, message: `path not under allowed roots: ${raw}` } }, 400);
    const listed = listDir(resolved.path);
    if (!listed.ok) {
      const status = listed.reason === "not-found" ? 404 : 400;
      return c.json({ error: { code: listed.reason, message: listed.reason } }, status);
    }
    return c.json({ path: listed.path, entries: listed.entries });
  });

  app.post("/api/upload", async (c) => {
    const body = await c.req.json().catch(() => null);
    const parsed = uploadSchema.safeParse(body);
    if (!parsed.success) return c.json({ error: { code: "bad-request", message: parsed.error.message } }, 400);
    const res = writeUpload(cfg.sessionDir, parsed.data.relPath, parsed.data.base64);
    if (!res.ok) {
      const status = res.reason === "too-large" ? 413 : 400;
      return c.json({ error: { code: res.reason, message: res.reason } }, status);
    }
    return c.json({ path: res.path, bytes: res.bytes });
  });

  return app;
}
```

Mount in `app.ts`: `app.route("/", fsRoutes(cfg));`

Route test `ui/server/src/routes/fs.test.ts`: compose `createApp` with the tmpdir as the only allowed root; assert `GET /api/fs?path=<root>` 200 with entries; `GET /api/fs?path=/etc` 400 `outside-roots`; `POST /api/upload` with `{relPath:"t.txt", base64: Buffer.from("hi").toString("base64")}` → 200 `{bytes:2}` and the file exists under `<sessionDir>/uploads/t.txt`; `POST /api/upload` `{relPath:"../x"}` → 400.

- [ ] **Step 5: Run tests + typecheck + root suite**

Run: `npm run ui:test && npm run ui:typecheck && npm test`
Expected: all green; root unchanged.

- [ ] **Step 6: Commit**

```bash
git add ui/server/src/
git commit -m "feat(ui): fs browse + upload APIs with allowed-roots traversal guard"
```

---

### Task 6: Engine cancel hook + pre-verify progress emit, seed-recover adapter

Implements spec §4 (adapter), §6 (cancellation hook). The ONLY `src/` modifications of this plan: additive optional fields/hooks, zero CLI behavior change.

**Files:**
- Modify: `src/seed-recover/engine.ts` (cancel option + result field + pre-verify progress emit), `ui/server/src/index.ts` (register runner), `ui/server/src/app.ts`/`routes/health.ts` (manifest already dynamic from Task 4 — verify)
- Create: `ui/server/src/adapters/seed-recover.ts`
- Test: `tests/unit/seed-recover-cancel.test.ts` (ROOT suite), `ui/server/src/adapters/seed-recover.test.ts` (UI suite)

**Interfaces:**
- Consumes: `recoverSeed`, `SeedRecoverOptions`, `SeedRecoverResult` (engine); `JobRunner`/`JobContext`/`JobOutcome` (types.ts); JobService composition (Tasks 3-4).
- Produces:
  - `SeedRecoverOptions.shouldCancel?: () => boolean` — when it returns true, the main loop stops at the next batch boundary.
  - `SeedRecoverResult.cancelled: boolean` — always present; true when stopped early via shouldCancel.
  - Progress emit moved EARLIER in the loop: emitted immediately after each batch is assembled, BEFORE verification (so a batch that finds the answer still produces a progress event; previously onProgress fired only on non-found batches). If an existing root test asserts the old emit timing, prefer keeping the pre-verify emit and fixing the test's expectation ONLY if it asserts call ORDER with the old semantics — otherwise leave existing tests untouched; if a test breaks in a way that requires semantic change, report DONE_WITH_CONCERNS instead of editing engine tests.
  - `seedRecoverRunner: JobRunner` (capability "seed-recover"): zod schema `{ phrase: string | string[], knownAddress: string, coin: "btc"|"eth"|"cosmos", positions?: number[], passphrase?: string, gpu?: boolean }`; phrase string → `trim().split(/\s+/)`; maps outcome: cancelled → `{status:"cancelled"}`, found → `{status:"found", secret:{name:"mnemonic", value}}`, else `{status:"not-found"}`; summaries carry `candidatesTested`/`elapsedMs`.

- [ ] **Step 1: Write the failing cancel test (root suite)**

Create `tests/unit/seed-recover-cancel.test.ts`:

```ts
import { describe, expect, it } from "vitest";
import { recoverSeed } from "../../src/seed-recover/engine.js";

const ORACLE = "fortune balcony kiss bottom dream obey repair legal actress hurdle offer dry".split(" ");
// A VALID cosmos address NOT derivable from the oracle phrase (abandon×11+about vector,
// pinned in tests/unit/seed-recover.test.ts) — guarantees found:false so cancellation,
// not discovery, ends the run deterministically.
const NON_MATCHING_COSMOS = "cosmos19rl4cm2hmr8afy4kldpxz3fka4jguq0auqdal4";

describe("recoverSeed cancellation", () => {
  it("stops at a batch boundary when shouldCancel returns true", async () => {
    const phrase = ORACLE.slice();
    phrase[1] = "?"; // 1 unknown → 2048 combinations, fast
    let stop = false;
    const result = await recoverSeed({
      phrase,
      knownAddress: NON_MATCHING_COSMOS,
      coin: "cosmos",
      onProgress: () => { stop = true; },
      shouldCancel: () => stop,
    });
    expect(result.cancelled).toBe(true);
    expect(result.found).toBe(false);
    expect(result.candidatesTested).toBeGreaterThan(0);
  });

  it("defaults cancelled to false and never consults shouldCancel when absent", async () => {
    const phrase = ORACLE.slice();
    phrase[1] = "?";
    const result = await recoverSeed({
      phrase,
      knownAddress: NON_MATCHING_COSMOS,
      coin: "cosmos",
    });
    expect(result.cancelled).toBe(false);
    expect(result.found).toBe(false);
  });
});
```

- [ ] **Step 2: Run to verify failure**

Run: `npx vitest run tests/unit/seed-recover-cancel.test.ts`
Expected: FAIL — `result.cancelled` undefined (field does not exist yet).

- [ ] **Step 3: Modify src/seed-recover/engine.ts (additive only)**

1. In `SeedRecoverOptions`, add after `gpu?: boolean;`:

```ts
  /** Cooperative cancellation: when it returns true, the main loop stops at the
   *  next batch boundary (UI job cancel). CLI never passes this. */
  shouldCancel?: () => boolean;
```

2. In `SeedRecoverResult`, add:

```ts
  /** True when the run stopped early because shouldCancel() returned true. */
  cancelled: boolean;
```

3. In `recoverSeed`, declare `let cancelled = false;` beside `let verified = 0;`.
4. At the TOP of the main `for (;;) {` loop body, insert:

```ts
      if (options.shouldCancel?.() === true) {
        cancelled = true;
        break;
      }
```

5. Move the `options.onProgress?.({...})` emit to IMMEDIATELY AFTER the batch is assembled and the empty-batch break (`if (batch.length === 0) break;`), BEFORE pool dispatch/verification:

```ts
      options.onProgress?.({
        examined: stats.examined,
        valid: stats.valid,
        verified,
        elapsedMs: Date.now() - startMs,
      });
```

(remove the old post-verification emit).
6. In the return object, add `cancelled,` beside `found,`.
7. Update the function JSDoc: mention cancellation + the cancelled field.

- [ ] **Step 4: Run cancel test + root suite**

Run: `npx vitest run tests/unit/seed-recover-cancel.test.ts && npm test`
Expected: new tests pass; root suite green with ONLY the 3 sanctioned failures (if a seed-recover progress-timing test breaks per the interface note, follow the note's rule).

- [ ] **Step 5: Write the adapter (failing test first)**

Create `ui/server/src/adapters/seed-recover.test.ts`:

```ts
import { describe, expect, it } from "vitest";
import { mkdtempSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { createApp } from "../app.js";
import { loadConfig } from "../config.js";
import { JobRegistry } from "../jobs/registry.js";
import { SseBroadcaster } from "../jobs/broadcaster.js";
import { JobService } from "../jobs/runner.js";
import { SecretVault } from "../secrets/vault.js";
import { seedRecoverRunner } from "./seed-recover.js";

// Provenance: tests/unit/seed-recover.test.ts — oracle mnemonic + its pinned
// cosmos address (Slip10 + bech32 via the repo's own derive.ts pipeline).
const ORACLE = "fortune balcony kiss bottom dream obey repair legal actress hurdle offer dry";
const ORACLE_COSMOS = "cosmos1nptjyl3hlhnkm786cm98q5rcgje9c7xmjmd456";

function compose() {
  const cfg = loadConfig({ sessionDir: mkdtempSync(join(tmpdir(), "ui-adapt-")) });
  const registry = new JobRegistry(cfg.sessionDir);
  const broadcaster = new SseBroadcaster();
  const vault = new SecretVault();
  const svc = new JobService(registry, broadcaster, cfg.sessionDir, (id, s) => vault.set(id, s.name, s.value));
  svc.register(seedRecoverRunner);
  return { app: createApp(cfg, { jobsService: svc, broadcaster, vault }), cfg, registry, svc, vault };
}

async function pollTerminal(svc: JobService, jobId: string): Promise<string> {
  for (let i = 0; i < 600; i++) {
    const rec = svc.get(jobId);
    if (rec !== null && ["found", "not-found", "failed", "cancelled"].includes(rec.status)) return rec.status;
    await new Promise((r) => setTimeout(r, 50));
  }
  return "timeout";
}

describe("seed-recover adapter", () => {
  it("recovers the oracle mnemonic with one unknown word", async () => {
    const { app, svc, vault } = compose();
    const phrase = ORACLE.split(" ").map((w, i) => (i === 1 ? "?" : w)).join(" ");
    const res = await app.request("/api/jobs", {
      method: "POST", headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ capability: "seed-recover", params: { phrase, knownAddress: ORACLE_COSMOS, coin: "cosmos" } }),
    });
    expect(res.status).toBe(202);
    const { job } = (await res.json()) as { job: { jobId: string } };
    expect(await pollTerminal(svc, job.jobId)).toBe("found");
    const secrets = await (await app.request(`/api/jobs/${job.jobId}/secrets`)).json();
    expect(secrets).toEqual({ secrets: [{ name: "mnemonic", value: ORACLE.split(" ").map((w, i) => (i === 1 ? "balcony" : w)).join(" ") }] });
    expect(vault.get(job.jobId, "mnemonic")).toContain("balcony");
  });

  it("rejects invalid params with a clean failed outcome", async () => {
    const { app, svc } = compose();
    const res = await app.request("/api/jobs", {
      method: "POST", headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ capability: "seed-recover", params: { phrase: "not a mnemonic", coin: "dog" } }),
    });
    const { job } = (await res.json()) as { job: { jobId: string } };
    expect(await pollTerminal(svc, job.jobId)).toBe("failed");
    expect(svc.get(job.jobId)?.error).toContain("invalid params");
  });

  it("never writes the phrase words to the registry file", async () => {
    const { app, svc, cfg } = compose();
    const phrase = ORACLE.split(" ").map((w, i) => (i === 1 ? "?" : w)).join(" ");
    const res = await app.request("/api/jobs", {
      method: "POST", headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ capability: "seed-recover", params: { phrase, knownAddress: ORACLE_COSMOS, coin: "cosmos" } }),
    });
    const { job } = (await res.json()) as { job: { jobId: string } };
    await pollTerminal(svc, job.jobId);
    const { readFileSync } = await import("node:fs");
    const disk = readFileSync(join(cfg.sessionDir, "ui", "jobs", `${job.jobId}.json`), "utf8");
    expect(disk).not.toContain("fortune");
    expect(disk).not.toContain("balcony");
  });
});
```

Run: `npm run ui:test` → FAIL (cannot resolve `./seed-recover.js`).

- [ ] **Step 6: Write the adapter**

Create `ui/server/src/adapters/seed-recover.ts`:

```ts
import { z } from "zod";
import { recoverSeed } from "../../../src/seed-recover/engine.js";
import type { JobContext, JobOutcome, JobRunner } from "../types.js";

const paramsSchema = z.object({
  phrase: z.union([z.string().min(1), z.array(z.string().min(1)).min(12).max(24)]),
  knownAddress: z.string().min(1),
  coin: z.enum(["btc", "eth", "cosmos"]),
  positions: z.array(z.number().int().positive()).optional(),
  passphrase: z.string().optional(),
  gpu: z.boolean().optional(),
});

export const seedRecoverRunner: JobRunner = {
  capability: "seed-recover",
  async run(ctx: JobContext): Promise<JobOutcome> {
    const parsed = paramsSchema.safeParse(ctx.params);
    if (!parsed.success) {
      return { status: "failed", summary: { found: false }, error: `invalid params: ${parsed.error.message}` };
    }
    const p = parsed.data;
    const phrase = typeof p.phrase === "string" ? p.phrase.trim().split(/\s+/) : p.phrase;
    const result = await recoverSeed({
      phrase,
      knownAddress: p.knownAddress,
      coin: p.coin,
      positions: p.positions,
      passphrase: p.passphrase ?? "",
      gpu: p.gpu ?? false,
      onProgress: (prog) => ctx.emitProgress(prog),
      shouldCancel: ctx.shouldCancel,
    });
    const base = { candidatesTested: result.candidatesTested, elapsedMs: result.elapsedMs };
    if (result.cancelled) return { status: "cancelled", summary: { found: false, ...base, note: "cancelled" } };
    if (result.found && result.mnemonic !== null) {
      return { status: "found", summary: { found: true, ...base }, secret: { name: "mnemonic", value: result.mnemonic } };
    }
    return { status: "not-found", summary: { found: false, ...base, note: "no address match within the search space" } };
  },
};
```

Register in `ui/server/src/index.ts`: `svc.register(seedRecoverRunner);` (import from `./adapters/seed-recover.js`).

- [ ] **Step 7: Run everything**

Run: `npm run ui:test && npm run ui:typecheck && npm test`
Expected: all green; root suite unchanged except the new cancel tests.

- [ ] **Step 8: Commit**

```bash
git add src/seed-recover/engine.ts tests/unit/seed-recover-cancel.test.ts ui/server/src/
git commit -m "feat(ui): seed-recover vertical slice — engine cancel hook + adapter"
```

---

### Task 7: Client skeleton — Vite+React+Tailwind app, Jobs page, SSE, SecretField

Implements spec §10 (Jobs view, Results view, SecretField), §9 (SPA serving, CSP), §3 (client layout). No client unit tests in M1 (goal proof #3's chrome-devtools verification + ui:e2e cover behavior; component tests arrive with the parity plans if demanded).

**Files:**
- Create: `ui/client/vite.config.ts`, `ui/client/tsconfig.json`, `ui/client/index.html`, `ui/client/tailwind.config.js`, `ui/client/postcss.config.js`, `ui/client/src/index.css`, `ui/client/src/main.tsx`, `ui/client/src/App.tsx`, `ui/client/src/api/client.ts`, `ui/client/src/api/sse.ts`, `ui/client/src/components/SecretField.tsx`, `ui/client/src/components/JobProgress.tsx`, `ui/client/src/pages/JobsPage.tsx`
- Modify: `ui/server/src/app.ts` (serve static build + SPA fallback when `ui/client/dist/index.html` exists), `ui/server/src/index.ts` (nothing), `package.json` (client devDeps + `ui:dev:client`, extend `ui:build`, `ui:typecheck`)
- Test: build + typecheck gates only (see Steps).

**Interfaces:**
- Consumes: all API routes (Tasks 1-6).
- Produces: `ui/client/dist` static bundle; server serves it at `/` (SPA fallback to index.html for non-/api GETs); `npm run ui:start` = full app on one port.

**Dependency pins (install once):** ALL UI deps go in as devDependencies — `vite@^6 @vitejs/plugin-react@^4 tailwindcss@^3.4 postcss@^8 autoprefixer@^10 @types/react@^18 @types/react-dom@^18 react@^18.3 react-dom@^18.3`. React/react-dom are bundled into the client by vite and never imported by the server bundle, so production `dependencies` stays CLI-only. Exact resolved versions land in package-lock; spec §12.4 satisfied.

- [ ] **Step 1: Install client deps + configs**

Run: `npm install --save-dev vite@^6 @vitejs/plugin-react@^4 tailwindcss@^3.4 postcss@^8 autoprefixer@^10 @types/react@^18 @types/react-dom@^18 react@^18.3 react-dom@^18.3`
Expected: exit 0; production dependencies unchanged.

`ui/client/vite.config.ts`:

```ts
import { defineConfig } from "vite";
import react from "@vitejs/plugin-react";
import { fileURLToPath } from "node:url";
import { dirname } from "node:path";

const here = dirname(fileURLToPath(import.meta.url));

export default defineConfig({
  root: here,
  plugins: [react()],
  server: {
    port: 5173,
    proxy: { "/api": { target: "http://127.0.0.1:4310", changeOrigin: false } },
  },
  build: { outDir: "dist", emptyOutDir: true },
});
```

`ui/client/tsconfig.json`:

```json
{
  "compilerOptions": {
    "target": "ES2022",
    "lib": ["ES2022", "DOM", "DOM.Iterable"],
    "module": "ESNext",
    "moduleResolution": "Bundler",
    "jsx": "react-jsx",
    "strict": true,
    "noUncheckedIndexedAccess": true,
    "noEmit": true,
    "skipLibCheck": true,
    "types": []
  },
  "include": ["src"]
}
```

`ui/client/index.html`:

```html
<!doctype html>
<html lang="en">
  <head>
    <meta charset="UTF-8" />
    <meta name="viewport" content="width=device-width, initial-scale=1.0" />
    <title>reflexion-recover — operator UI</title>
  </head>
  <body>
    <div id="root"></div>
    <script type="module" src="/src/main.tsx"></script>
  </body>
</html>
```

`ui/client/tailwind.config.js`:

```js
/** @type {import('tailwindcss').Config} */
export default {
  content: ["./index.html", "./src/**/*.{ts,tsx}"],
  theme: { extend: {} },
  plugins: [],
};
```

`ui/client/postcss.config.js`:

```js
export default { plugins: { tailwindcss: {}, autoprefixer: {} } };
```

`ui/client/src/index.css`:

```css
@tailwind base;
@tailwind components;
@tailwind utilities;
```

Scripts: `ui:dev:client` = `vite --config ui/client/vite.config.ts`; extend `ui:build` = `tsup --config ui/server/tsup.config.ts && vite build --config ui/client/vite.config.ts`; extend `ui:typecheck` = `tsc -p ui/server --noEmit && tsc -p ui/client --noEmit`. ALSO FIX (Task 1 review carry-forward): `ui:start` must become `node ui/server/dist/index.js` — tsup's single entry (ui/server/src/index.ts) emits index.js, so the current `ui-server.js` target is broken; verify with the Step 6 smoke. `ui/client/dist/` is already gitignored (Task 1).

- [ ] **Step 2: Write the API client + SSE hook**

`ui/client/src/api/client.ts`:

```ts
export interface JobProgressDTO { examined?: number; valid?: number; verified?: number; elapsedMs?: number }
export interface JobResultDTO { found: boolean; candidatesTested?: number; elapsedMs?: number; addresses?: string[]; note?: string }
export interface JobDTO {
  jobId: string; capability: string; status: string;
  createdAt: string; updatedAt: string;
  progress?: JobProgressDTO; result?: JobResultDTO; error?: string; secretAvailable: boolean;
}

export async function api<T>(path: string, init?: RequestInit): Promise<T> {
  const res = await fetch(path, { ...init, headers: { "Content-Type": "application/json", ...(init?.headers ?? {}) } });
  const body = await res.json().catch(() => ({}));
  if (!res.ok) throw new Error((body as { error?: { message?: string } }).error?.message ?? `HTTP ${res.status}`);
  return body as T;
}

export const listJobs = () => api<{ jobs: JobDTO[] }>("/api/jobs");
export const getJob = (id: string) => api<{ job: JobDTO }>(`/api/jobs/${id}`);
export const startJob = (capability: string, params: Record<string, unknown>) =>
  api<{ job: JobDTO }>("/api/jobs", { method: "POST", body: JSON.stringify({ capability, params }) });
export const cancelJob = (id: string) => api<{ cancelled: boolean }>(`/api/jobs/${id}/cancel`, { method: "POST" });
export const revealSecrets = (id: string) =>
  api<{ secrets: { name: string; value: string }[] }>(`/api/jobs/${id}/secrets`);
```

`ui/client/src/api/sse.ts`:

```ts
import { useEffect, useRef, useState } from "react";
import type { JobDTO, JobProgressDTO, JobResultDTO } from "./client";

export interface JobLive {
  progress?: JobProgressDTO;
  result?: JobResultDTO;
  status?: string;
  connected: boolean;
}

export function useJobEvents(jobId: string | null, onDone?: (job: JobDTO) => void): JobLive {
  const [live, setLive] = useState<JobLive>({ connected: false });
  const esRef = useRef<EventSource | null>(null);
  useEffect(() => {
    if (jobId === null) return;
    const es = new EventSource(`/api/jobs/${jobId}/events`);
    esRef.current = es;
    setLive((s) => ({ ...s, connected: true }));
    es.addEventListener("progress", (e) => setLive((s) => ({ ...s, progress: JSON.parse((e as MessageEvent).data) })));
    es.addEventListener("result", (e) => setLive((s) => ({ ...s, result: JSON.parse((e as MessageEvent).data) })));
    es.addEventListener("done", async (e) => {
      const data = JSON.parse((e as MessageEvent).data) as { jobId: string; status: string };
      setLive((s) => ({ ...s, status: data.status }));
      es.close();
      const job = await fetch(`/api/jobs/${data.jobId}`).then((r) => r.json()) as { job: JobDTO };
      onDone?.(job.job);
    });
    es.onerror = () => setLive((s) => ({ ...s, connected: false }));
    return () => { es.close(); setLive({ connected: false }); };
  }, [jobId, onDone]);
  return live;
}
```

- [ ] **Step 3: Write SecretField + JobProgress components**

`ui/client/src/components/SecretField.tsx`:

```tsx
import { useState } from "react";

export function SecretField({ name, value }: { name: string; value: string }) {
  const [revealed, setRevealed] = useState(false);
  const [copied, setCopied] = useState(false);
  return (
    <div className="flex items-center gap-2 font-mono text-sm">
      <span className="text-slate-400">{name}:</span>
      <span>{revealed ? value : "•".repeat(Math.min(value.length, 32))}</span>
      <button className="px-2 py-0.5 text-xs border rounded" onClick={() => setRevealed((r) => !r)}>
        {revealed ? "hide" : "reveal"}
      </button>
      <button
        className="px-2 py-0.5 text-xs border rounded"
        onClick={() => { void navigator.clipboard.writeText(value); setCopied(true); setTimeout(() => setCopied(false), 1500); }}
      >
        {copied ? "copied" : "copy"}
      </button>
    </div>
  );
}
```

`ui/client/src/components/JobProgress.tsx`:

```tsx
import type { JobProgressDTO } from "../api/client";

export function JobProgress({ progress }: { progress?: JobProgressDTO }) {
  if (progress === undefined) return <div className="text-sm text-slate-400">waiting for progress…</div>;
  return (
    <div className="text-sm font-mono">
      examined={progress.examined ?? 0} valid={progress.valid ?? 0} verified={progress.verified ?? 0} elapsed={Math.round((progress.elapsedMs ?? 0) / 1000)}s
    </div>
  );
}
```

- [ ] **Step 4: Write JobsPage + App + main**

`ui/client/src/pages/JobsPage.tsx` — job launcher form (capability select limited to "seed-recover" for M1; phrase textarea; knownAddress input; coin select btc|eth|cosmos; optional passphrase input; submit → startJob → append to list), job list (capability, status badge, createdAt, click → detail), job detail panel (useJobEvents live progress + JobProgress + cancel button (when status running) + result summary + secrets via revealSecrets → SecretField list + error display). Style with Tailwind utility classes, dark-neutral palette, no external assets. Keep it under ~200 lines; completeness over beauty.

`ui/client/src/App.tsx`: renders `<JobsPage />` inside a simple header ("reflexion-recover — operator UI"). `ui/client/src/main.tsx`: standard React 18 `createRoot(...).render(<App />)` + imports `./index.css`.

- [ ] **Step 5: Server static serving + SPA fallback**

Add `clientDir: string` to `UiConfig` (types.ts) and `loadConfig` — default `resolve(process.cwd(), "ui/client/dist")`, overridable via env `UI_CLIENT_DIR`. Then in `ui/server/src/app.ts`, after the API routes:

```ts
  // Static client (production): serve the built SPA when present; index.html
  // fallback for non-/api GETs (SPA deep links). Needs: existsSync/readFileSync
  // from node:fs, join from node:path, serveStatic from @hono/node-server/serve-static.
  const clientIndex = join(cfg.clientDir, "index.html");
  if (existsSync(clientIndex)) {
    const CSP = "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'";
    app.use("*", async (c, next) => {
      c.header("Content-Security-Policy", CSP);
      await next();
    });
    app.use("/", serveStatic({ root: cfg.clientDir }));
    app.get("*", (c) => {
      if (c.req.path.startsWith("/api/")) {
        return c.json({ error: { code: "not-found", message: "unknown endpoint" } }, 404);
      }
      return c.html(readFileSync(clientIndex, "utf8"));
    });
  }
```

The static block only activates when the build exists (dist is gitignored), so API-only test environments are unaffected. The `/api` check inside the fallback keeps unknown API routes on JSON 404s. Verify the CSP against the built output: Tailwind emits an external CSS file, so the strict form should work; relax `style-src` only if the build demonstrably requires it, and record the choice.

- [ ] **Step 6: Build + typecheck + manual smoke**

Run: `npm run ui:typecheck && npm run ui:build && npm test`
Expected: all exit 0; `ui/client/dist/index.html` exists; root suite unchanged.
Smoke: `node ui/server/dist/ui-server.js` in background → `curl -s http://127.0.0.1:4310/api/health` OK; `curl -s http://127.0.0.1:4310/ | head -3` returns the SPA HTML. Kill server.

- [ ] **Step 7: Commit**

```bash
git add ui/client/ ui/server/src/app.ts ui/server/src/config.ts ui/server/src/index.ts package.json package-lock.json
git commit -m "feat(ui): operator client — jobs page with SSE progress, cancel, secret reveal"
```

---

### Task 8: Scripted E2E + chrome-devtools verification

Implements goal proof #3 and #4 end-to-end.

**Files:**
- Create: `scripts/ui-e2e.ts`
- Modify: `package.json` (script `ui:e2e`)

**Interfaces:**
- Consumes: everything (server + client + adapter + engine hook).
- Produces: `npm run ui:e2e` → exit 0 on PASS with a printed summary; exit 1 on FAIL.

- [ ] **Step 1: Write scripts/ui-e2e.ts**

```ts
/**
 * Scripted E2E for the operator UI platform (M1).
 * Boots the server (tsx, ephemeral port), runs a real seed-recover job against
 * the oracle fixture, asserts SSE progress streaming + found result + reveal,
 * then greps every durable surface for secret leakage.
 */
import { spawn } from "node:child_process";
import { mkdtempSync, readFileSync, readdirSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

const ORACLE = "fortune balcony kiss bottom dream obey repair legal actress hurdle offer dry".split(" ");
const ORACLE_WORDS = new Set(ORACLE);
const ORACLE_COSMOS = "cosmos1nptjyl3hlhnkm786cm98q5rcgje9c7xmjmd456";
const PORT = 4399;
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
    env: { ...process.env, UI_PORT: String(PORT), UI_SESSION_DIR: sessionDir },
    stdio: ["ignore", "pipe", "pipe"],
  });
  let serverLog = "";
  child.stdout?.on("data", (d: Buffer) => { serverLog += d.toString(); });
  child.stderr?.on("data", (d: Buffer) => { serverLog += d.toString(); });

  try {
    await waitHealth();
    console.log("server healthy; starting seed-recover job");

    // Subscribe to SSE BEFORE starting the job so we capture every frame.
    const startRes = await fetch(`${BASE}/api/jobs`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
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

    const eventsRes = await fetch(`${BASE}/api/jobs/${job.jobId}/events`);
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

    const secretsRes = await fetch(`${BASE}/api/jobs/${job.jobId}/secrets`);
    const secrets = (await secretsRes.json()) as { secrets: { name: string; value: string }[] };
    assert(secretsRes.status === 200 && secrets.secrets[0]?.name === "mnemonic", "reveal returns the mnemonic");
    assert(secrets.secrets[0]?.value === ORACLE.join(" "), "revealed mnemonic equals the oracle");

    // Hygiene greps: no oracle word in ANY durable surface or stream.
    const registryDir = join(sessionDir, "ui", "jobs");
    const registryText = readdirSync(registryDir).map((f) => readFileSync(join(registryDir, f), "utf8")).join("\n");
    const hasOracleWord = (text: string) => text.split(/\s+/).some((w) => ORACLE_WORDS.has(w));
    assert(!hasOracleWord(registryText), "registry files contain no oracle words");
    assert(!hasOracleWord(serverLog), "server log contains no oracle words");
    assert(!hasOracleWord(sseRaw), "SSE stream contains no oracle words");
    assert(!/fortune|balcony|hurdle/.test(serverLog), "server log greps clean for oracle tokens");

    console.log("E2E PASS — seed-recover vertical slice verified end to end");
  } finally {
    child.kill("SIGTERM");
  }
}

main().catch((err) => { console.error(err instanceof Error ? err.message : err); process.exit(1); });
```

Note: the SSE subscribe lands after the job starts — the broadcaster's bounded history replay (Task 3) makes capture deterministic regardless of timing. The reveal response and registry are the ONLY places oracle words may appear (plus the SPA DOM after reveal). The SSE `result`/`done` frames carry summaries only.

- [ ] **Step 2: Add script + run**

`package.json`: `"ui:e2e": "tsx scripts/ui-e2e.ts"`.

Run: `npm run ui:e2e`
Expected: "E2E PASS" with all ok lines; exit 0.

- [ ] **Step 3: chrome-devtools verification (agent-driven, recorded)**

With the platform built (`npm run ui:build`), start `node ui/server/dist/ui-server.js`, then via chrome-devtools MCP: open `http://127.0.0.1:4310`, use the launcher form (oracle phrase with one `?`, ORACLE_COSMOS address, coin cosmos), watch the Jobs page show LIVE progress, confirm the result renders `found`, click reveal on the mnemonic secret, and capture screenshots into `.ui-session/e2e-shots/` (jobs-running.png, result-revealed.png). Record what was seen in the implementation report — this satisfies goal proof #3's chrome-devtools clause.

- [ ] **Step 4: Commit**

```bash
git add scripts/ui-e2e.ts package.json
git commit -m "test(ui): scripted E2E — SSE streaming, reveal, secret-hygiene greps"
```

---

## Milestone exit criteria (M1 = goal proof #3 achievable)

- [ ] `npm test` green (364+ passed, 3 sanctioned) — includes new `tests/unit/seed-recover-cancel.test.ts`
- [ ] `npm run ui:test && npm run ui:typecheck && npm run ui:build` all exit 0
- [ ] `npm run ui:e2e` prints E2E PASS
- [ ] chrome-devtools walkthrough screenshots captured + recorded
- [ ] `.ui-session/`, `ui/client/dist/`, `ui/server/dist/` gitignored; root tsconfig/vitest untouched

## Execution handoff

Subagent-driven development (per the goal contract): fresh implementer per task, task review after each, briefs extracted from this plan. Tasks 1-6 are strictly sequential (each consumes the prior task's interfaces); Task 7 depends on Tasks 1-6 server surface; Task 8 depends on all.

Deferred to later plans (NOT M1): token-auth enforcement + non-loopback bind (M4 hardening), dashboard page (M2), sync-command endpoints + humanized labels (M2+), README/OPERATOR.md updates (M4). The M2-M4 plans are written AFTER M1 merges, informed by what the platform actually looked like in practice.
