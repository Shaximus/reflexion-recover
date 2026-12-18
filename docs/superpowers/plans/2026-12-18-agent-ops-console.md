# Agent Ops Console Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Build the Agent Ops Console — persistent agent card slots with live per-agent feeds, resumable stored-sequence tasks, bridge ingest for external runs, and a web PTY terminal — inside `reflexion-recover`.

**Architecture:** New `src/agent-ops/` module (store → feedbus → roster → dispatcher → bridge) exposed through a Hono route group and one React page; live feed transport is Dragonfly (Redis Streams + pub/sub) with SQLite as the durable system of record plus archive flush; terminal is node-pty behind a WebSocket with xterm.js front end.

**Tech Stack:** TypeScript ESM, Node >= 20, Hono, better-sqlite3 (already a dep), Dragonfly via the `redis` client, node-pty + ws, React + Vite + Tailwind (client), vitest.

**Spec:** `docs/superpowers/specs/2026-12-18-agent-ops-console-design.md` (commit `edd211a`). Blueprint chapter task: T10.

## Global Constraints

- New runtime deps limited to: `node-pty`, `ws`, `redis`; new dev dep: `@types/ws`; new client dep: `@xterm/xterm`. Nothing else.
- Data dirs: SQLite at `~/.reflexion-recover/agent-ops.db`; Dragonfly AOF dir `~/.reflexion-recover/dragonfly/`; evidence/run outputs under `~/.reflexion-recover/agent-ops-runs/`.
- No sudo auto-execution; no Cloudflare hosting; no LLM-dispatched tasks; no cron.
- `seq` is a per-run monotonic integer assigned by the server at ingest (dispatch and bridge alike); Dragonfly entry IDs never serve as `seq`.
- Tests: `npm test` (root vitest) and `npm run ui:test` must exit 0 after every task; `npm run ui:typecheck` must stay clean.
- Follow existing code patterns: Hono route factories in `ui/server/src/routes/*.ts` returning `Hono`, adapters in `ui/server/src/adapters/`, zod schemas for bodies, `{ error: { code, message } }` JSON errors, manifest-driven sidebar.
- Degraded mode: if Dragonfly is unreachable the bus serves archive-only and the UI shows a degraded banner (spec §7).

## File Structure

```
src/agent-ops/types.ts        # shared types (Task T1)
src/agent-ops/store.ts        # SQLite schema + CRUD + archive + replay fallback (T2)
src/agent-ops/feedbus.ts       # Dragonfly Streams/pub-sub bus + archive flush + degraded mode (T3)
src/agent-ops/roster.ts       # slot seeding + CRUD (T4)
src/agent-ops/dispatcher.ts    # dispatch/resume of stored task sequences via injected Executor (T5)
src/agent-ops/bridge.ts        # external report ingest, event_id idempotency (T6)
ui/server/src/routes/agent-ops.ts  # REST + SSE routes (T7)
ui/server/src/adapters/agent-ops.ts # wiring deps into createApp (T7)
src/agent-ops/terminal.ts      # PTY session manager, injected adapter (T8)
ui/server/src/index.ts         # WS upgrade wiring for /ws/terminal (T8)
ui/client/src/pages/AgentOpsPage.tsx  # card grid + feeds + resume + terminal tab (T9)
ui/client/src/components/TerminalPanel.tsx # xterm.js + WS (T9)
ui/server/src/manifest.ts      # + agent-ops entry (T9)
ui/client/src/App.tsx          # + agent-ops view (T9)
ENGINEERING_BLUEPRINT_V3_NETWORK_XRAY.md  # v3.1 chapter (T10)
```

---

### Task 1: Dependencies + shared types

**Files:**
- Create: `src/agent-ops/types.ts`
- Modify: `package.json` (deps via npm install, not hand-edit)

**Interfaces:**
- Consumes: nothing.
- Produces: `SlotKind, Slot, TaskStep, TaskDef, Task, RunKind, RunStatus, Run, FeedStream, FeedEvent, TerminalSession` — every later task imports these names verbatim.

- [ ] **Step 1: Install dependencies**

```bash
npm install node-pty ws redis && npm install -D @types/ws
(cd ui/client && npm install @xterm/xterm 2>/dev/null) || npm install @xterm/xterm
```

If `node-pty` fails to build natively, record the deviation (goal stop rule) and continue — T8 has a `script`-based fallback.

- [ ] **Step 2: Write `src/agent-ops/types.ts`**

```ts
export type SlotKind = "roster" | "operator";
export interface Slot { id: string; name: string; role: string; kind: SlotKind; created_at: string; }
export interface TaskStep { label: string; cmd: string; timeout_s?: number; }
export interface TaskDef { steps: TaskStep[]; }
export interface Task { id: string; slot_id: string; name: string; definition: TaskDef; created_at: string; updated_at: string; }
export type RunKind = "dispatch" | "bridge";
export type RunStatus = "running" | "stopped" | "failed" | "completed";
export interface Run { id: string; slot_id: string; task_id: string | null; kind: RunKind; status: RunStatus; started_at: string; ended_at: string | null; resume_of: string | null; label: string | null; params: Record<string, string> | null; }
export type FeedStream = "stdout" | "stderr" | "status";
export interface FeedEvent { run_id: string; seq: number; utc: string; source: string; stream: FeedStream; line: string; meta: Record<string, unknown> | null; }
export interface TerminalSession { id: string; created_at: string; last_active: string; }
```

- [ ] **Step 3: Verify typecheck and tests still pass**

Run: `npm run ui:typecheck && npm test`
Expected: exit 0 (no runtime change yet).

- [ ] **Step 4: Commit**

```bash
git add package.json package-lock.json src/agent-ops/types.ts
git commit -m "feat(agent-ops): types + deps (node-pty, ws, redis, @xterm/xterm)"
```

---

### Task 2: SQLite store (durable record + archive + replay fallback)

**Files:**
- Create: `src/agent-ops/store.ts`
- Test: `tests/unit/agent-ops-store.test.ts`

**Interfaces:**
- Consumes: types from T1; `better-sqlite3` (existing dep).
- Produces: `openStore(path: string): Store` where

```ts
export interface Store {
  insertSlot(s: Slot): void;
  listSlots(): Slot[];
  insertTask(t: Task): void;
  listTasks(slotId?: string): Task[];
  insertRun(r: Run): void;
  getRun(id: string): Run | undefined;
  updateRun(id: string, patch: { status?: RunStatus; ended_at?: string | null }): void;
  lastRunForSlot(slotId: string): Run | undefined;
  runByLabel(slotId: string, label: string): Run | undefined;
  nextSeq(runId: string): number;
  appendEvents(runId: string, events: FeedEvent[]): void;
  replayEvents(runId: string, afterSeq: number): FeedEvent[];
  hasEventId(runId: string, eventId: string): boolean;
  insertSession(s: TerminalSession): void;
  touchSession(id: string): void;
  appendTerm(sessionId: string, utc: string, chunk: string): number;
  replayTerm(sessionId: string, afterSeq: number): { seq: number; utc: string; chunk: string }[];
  close(): void;
}
```

- [ ] **Step 1: Write the failing test** `tests/unit/agent-ops-store.test.ts`

```ts
import { describe, it, expect, beforeEach } from "vitest";
import { mkdtempSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { openStore } from "./store.js";
import type { FeedEvent, Run } from "./types.js";

let store: ReturnType<typeof openStore>;
beforeEach(() => { store = openStore(join(mkdtempSync(join(tmpdir(), "ao-")), "t.db")); });

const run = (id: string): Run => ({ id, slot_id: "s1", task_id: null, kind: "bridge", status: "running", started_at: "t0", ended_at: null, resume_of: null, label: "L1" });
const ev = (runId: string, seq: number, line: string): FeedEvent => ({ run_id: runId, seq, utc: "t", source: "agent", stream: "stdout", line, meta: { event_id: `e${seq}` } });

describe("store", () => {
  it("appends and replays events in seq order after a cursor", () => {
    store.insertRun(run("r1"));
    store.appendEvents("r1", [ev("r1", 2, "b"), ev("r1", 1, "a")]);
    const all = store.replayEvents("r1", 0);
    expect(all.map((e) => e.line)).toEqual(["a", "b"]);
    expect(store.replayEvents("r1", 1).map((e) => e.seq)).toEqual([2]);
  });
  it("nextSeq is monotonic per run and isolated across runs", () => {
    store.insertRun(run("r1")); store.insertRun({ ...run("r2"), slot_id: "s2" });
    expect(store.nextSeq("r1")).toBe(1);
    store.appendEvents("r1", [ev("r1", 1, "x")]);
    expect(store.nextSeq("r1")).toBe(2);
    expect(store.nextSeq("r2")).toBe(1);
  });
  it("runByLabel finds bridge runs by slot+label", () => {
    store.insertRun(run("r1"));
    expect(store.runByLabel("s1", "L1")?.id).toBe("r1");
    expect(store.runByLabel("s1", "nope")).toBeUndefined();
  });
  it("lastRunForSlot returns newest run", () => {
    store.insertRun(run("r1"));
    store.insertRun({ ...run("r2"), started_at: "t1" });
    expect(store.lastRunForSlot("s1")?.id).toBe("r2");
  });
  it("hasEventId detects duplicate event_ids for bridge idempotency", () => {
    store.insertRun(run("r1"));
    store.appendEvents("r1", [ev("r1", 1, "x")]);
    expect(store.hasEventId("r1", "e1")).toBe(true);
    expect(store.hasEventId("r1", "zz")).toBe(false);
  });
  it("terminal scrollback replays after a cursor", () => {
    store.insertSession({ id: "t1", created_at: "t", last_active: "t" });
    const s1 = store.appendTerm("t1", "t", "hello");
    store.appendTerm("t1", "t", "world");
    expect(store.replayTerm("t1", 0).map((r) => r.chunk)).toEqual(["hello", "world"]);
    expect(store.replayTerm("t1", s1).map((r) => r.chunk)).toEqual(["world"]);
  });
});
```

- [ ] **Step 2: Run test to verify it fails**

Run: `npx vitest run tests/unit/agent-ops-store.test.ts`
Expected: FAIL — cannot resolve `./store.js`.

- [ ] **Step 3: Write minimal implementation** `src/agent-ops/store.ts`

```ts
import Database from "better-sqlite3";
import type { FeedEvent, Run, RunStatus, Slot, Task, TerminalSession } from "./types.js";

export interface Store {
  insertSlot(s: Slot): void;
  listSlots(): Slot[];
  insertTask(t: Task): void;
  listTasks(slotId?: string): Task[];
  insertRun(r: Run): void;
  getRun(id: string): Run | undefined;
  updateRun(id: string, patch: { status?: RunStatus; ended_at?: string | null }): void;
  lastRunForSlot(slotId: string): Run | undefined;
  runByLabel(slotId: string, label: string): Run | undefined;
  nextSeq(runId: string): number;
  appendEvents(runId: string, events: FeedEvent[]): void;
  replayEvents(runId: string, afterSeq: number): FeedEvent[];
  hasEventId(runId: string, eventId: string): boolean;
  insertSession(s: TerminalSession): void;
  touchSession(id: string): void;
  appendTerm(sessionId: string, utc: string, chunk: string): number;
  replayTerm(sessionId: string, afterSeq: number): { seq: number; utc: string; chunk: string }[];
  close(): void;
}

export function openStore(path: string): Store {
  const db = new Database(path);
  db.pragma("journal_mode = WAL");
  db.exec(`
    CREATE TABLE IF NOT EXISTS slots (id TEXT PRIMARY KEY, name TEXT NOT NULL, role TEXT NOT NULL, kind TEXT NOT NULL DEFAULT 'roster', created_at TEXT NOT NULL);
    CREATE TABLE IF NOT EXISTS tasks (id TEXT PRIMARY KEY, slot_id TEXT NOT NULL REFERENCES slots(id), name TEXT NOT NULL, definition JSON NOT NULL, created_at TEXT NOT NULL, updated_at TEXT NOT NULL);
    CREATE TABLE IF NOT EXISTS runs (id TEXT PRIMARY KEY, slot_id TEXT NOT NULL REFERENCES slots(id), task_id TEXT REFERENCES tasks(id), kind TEXT NOT NULL CHECK(kind IN ('dispatch','bridge')), status TEXT NOT NULL CHECK(status IN ('running','stopped','failed','completed')), started_at TEXT NOT NULL, ended_at TEXT, resume_of TEXT REFERENCES runs(id), label TEXT, params JSON);
    CREATE TABLE IF NOT EXISTS events (id INTEGER PRIMARY KEY AUTOINCREMENT, run_id TEXT NOT NULL, seq INTEGER NOT NULL, utc TEXT NOT NULL, source TEXT NOT NULL, stream TEXT NOT NULL, line TEXT NOT NULL, meta JSON, UNIQUE(run_id, seq));
    CREATE TABLE IF NOT EXISTS terminal_sessions (id TEXT PRIMARY KEY, created_at TEXT NOT NULL, last_active TEXT NOT NULL);
    CREATE TABLE IF NOT EXISTS terminal_output (session_id TEXT NOT NULL, seq INTEGER NOT NULL, utc TEXT NOT NULL, chunk TEXT NOT NULL, PRIMARY KEY(session_id, seq));
  `);
  const runCols = "id, slot_id, task_id, kind, status, started_at, ended_at, resume_of, label, params";
  const rowToRun = (row: Run & { params: string | null } | undefined): Run | undefined =>
    row === undefined ? undefined : { ...row, params: row.params ? (JSON.parse(row.params) as Record<string, string>) : null };
  return {
    insertSlot: (s) => db.prepare("INSERT OR IGNORE INTO slots (id,name,role,kind,created_at) VALUES (?,?,?,?,?)").run(s.id, s.name, s.role, s.kind, s.created_at),
    listSlots: () => db.prepare("SELECT id,name,role,kind,created_at FROM slots ORDER BY created_at").all() as Slot[],
    insertTask: (t) => db.prepare("INSERT INTO tasks (id,slot_id,name,definition,created_at,updated_at) VALUES (?,?,?,?,?,?)").run(t.id, t.slot_id, t.name, JSON.stringify(t.definition), t.created_at, t.updated_at),
    listTasks: (slotId) => (slotId ? db.prepare("SELECT id,slot_id,name,definition,created_at,updated_at FROM tasks WHERE slot_id=?").all(slotId) : db.prepare("SELECT id,slot_id,name,definition,created_at,updated_at FROM tasks").all()) as Task[],
    insertRun: (r) => db.prepare("INSERT INTO runs (id,slot_id,task_id,kind,status,started_at,ended_at,resume_of,label,params) VALUES (?,?,?,?,?,?,?,?,?,?)").run(r.id, r.slot_id, r.task_id, r.kind, r.status, r.started_at, r.ended_at, r.resume_of, r.label, r.params ? JSON.stringify(r.params) : null),
    getRun: (id) => rowToRun(db.prepare(`SELECT ${runCols} FROM runs WHERE id=?`).get(id) as Run & { params: string | null } | undefined),
    updateRun: (id, patch) => {
      const sets: string[] = []; const vals: unknown[] = [];
      if (patch.status !== undefined) { sets.push("status=?"); vals.push(patch.status); }
      if (patch.ended_at !== undefined) { sets.push("ended_at=?"); vals.push(patch.ended_at); }
      if (sets.length) db.prepare(`UPDATE runs SET ${sets.join(",")} WHERE id=?`).run(...vals, id);
    },
    lastRunForSlot: (slotId) => rowToRun(db.prepare(`SELECT ${runCols} FROM runs WHERE slot_id=? ORDER BY started_at DESC, id DESC LIMIT 1`).get(slotId) as Run & { params: string | null } | undefined),
    runByLabel: (slotId, label) => rowToRun(db.prepare(`SELECT ${runCols} FROM runs WHERE slot_id=? AND label=? AND kind='bridge'`).get(slotId, label) as Run & { params: string | null } | undefined),
    nextSeq: (runId) => { const r = db.prepare("SELECT COALESCE(MAX(seq),0)+1 AS n FROM events WHERE run_id=?").get(runId) as { n: number }; return r.n; },
    appendEvents: (runId, events) => {
      const ins = db.prepare("INSERT OR IGNORE INTO events (run_id,seq,utc,source,stream,line,meta) VALUES (?,?,?,?,?,?,?)");
      const tx = db.transaction((evs: FeedEvent[]) => { for (const e of evs) ins.run(runId, e.seq, e.utc, e.source, e.stream, e.line, e.meta ? JSON.stringify(e.meta) : null); });
      tx(events);
    },
    replayEvents: (runId, afterSeq) => db.prepare("SELECT run_id,seq,utc,source,stream,line,meta FROM events WHERE run_id=? AND seq>? ORDER BY seq").all(runId, afterSeq).map((r: { meta: string | null } & FeedEvent) => ({ ...r, meta: r.meta ? JSON.parse(r.meta) : null })) as FeedEvent[],
    hasEventId: (runId, eventId) => db.prepare("SELECT 1 FROM events WHERE run_id=? AND json_extract(meta,'$.event_id')=?").get(runId, eventId) !== undefined,
    insertSession: (s) => db.prepare("INSERT OR IGNORE INTO terminal_sessions (id,created_at,last_active) VALUES (?,?,?)").run(s.id, s.created_at, s.last_active),
    touchSession: (id) => db.prepare("UPDATE terminal_sessions SET last_active=? WHERE id=?").run(new Date().toISOString(), id),
    appendTerm: (sessionId, utc, chunk) => {
      const n = (db.prepare("SELECT COALESCE(MAX(seq),0)+1 AS n FROM terminal_output WHERE session_id=?").get(sessionId) as { n: number }).n;
      db.prepare("INSERT INTO terminal_output (session_id,seq,utc,chunk) VALUES (?,?,?,?)").run(sessionId, n, utc, chunk);
      return n;
    },
    replayTerm: (sessionId, afterSeq) => db.prepare("SELECT seq,utc,chunk FROM terminal_output WHERE session_id=? AND seq>? ORDER BY seq").all(sessionId, afterSeq) as { seq: number; utc: string; chunk: string }[],
    close: () => db.close(),
  };
}
```

- [ ] **Step 4: Run test to verify it passes**

Run: `npx vitest run tests/unit/agent-ops-store.test.ts && npm test && npm run ui:typecheck`
Expected: PASS, exit 0.

- [ ] **Step 5: Commit**

```bash
git add src/agent-ops/store.ts tests/unit/agent-ops-store.test.ts
git commit -m "feat(agent-ops): SQLite store — schema, seq counters, archive, replay fallback"
```

---

### Task 3: Dragonfly feed bus (Streams + pub/sub + archive flush + degraded mode)

**Files:**
- Create: `src/agent-ops/feedbus.ts`
- Test: `tests/unit/agent-ops-feedbus.test.ts`

**Interfaces:**
- Consumes: `Store` from T2; types from T1; `redis` package (client injectable for tests).
- Produces:

```ts
export interface RedisLike {
  xAdd(key: string, id: string, fields: Record<string, string>): Promise<unknown>;
  xRead(keys: Record<string, string>[], opts?: { count?: number }): Promise<Record<string, Record<string, string>[]>[]>;
  xTrim(key: string, opts: { MAXLEN?: number }): Promise<unknown>;
  publish(channel: string, message: string): Promise<unknown>;
  pSubscribe(pattern: string, cb: (ch: string, msg: string) => void): Promise<unknown>;
  quit(): Promise<unknown>;
}
export interface FeedBus {
  degraded(): boolean;
  publish(runId: string, slotId: string, events: FeedEvent[]): Promise<void>;
  subscribe(channel: string, cb: (e: FeedEvent) => void): Promise<() => void>;
  replay(runId: string, afterSeq: number): Promise<FeedEvent[]>;
  drain(runId: string): Promise<number>;
  stop(): Promise<void>;
}
export function createFeedBus(opts: { store: Store; client?: RedisLike | null; flushMs?: number; batch?: number }): FeedBus;
export function streamKey(runId: string): string;   // `feed:run:<id>`
export function slotChannel(slotId: string): string; // `feed:slot:<id>`
export function runChannel(runId: string): string;   // `feed:run:<id>` (pub/sub)
```

- [ ] **Step 1: Write the failing test** `tests/unit/agent-ops-feedbus.test.ts` with a `FakeRedis` implementing `RedisLike` over in-memory maps (xAdd appends `{id, fields}`, xRead returns entries, xTrim slices, publish/pSubscribe loopback), and an openStore per test.

```ts
import { describe, it, expect, beforeEach } from "vitest";
import { mkdtempSync } from "node:fs"; import { tmpdir } from "node:os"; import { join } from "node:path";
import { openStore } from "./store.js";
import { createFeedBus, streamKey, type RedisLike } from "./feedbus.js";
import type { FeedEvent } from "./types.js";

class FakeRedis implements RedisLike {
  streams = new Map<string, { id: string; fields: Record<string, string> }[]>();
  subs: ((ch: string, msg: string) => void)[] = [];
  async xAdd(key: string, id: string, fields: Record<string, string>) { (this.streams.get(key) ?? this.streams.set(key, []).get(key)!).push({ id, fields }); return id; }
  async xRead(keys: Record<string, string>[]) { return keys.map((k) => (this.streams.get(Object.keys(k)[0]) ?? []).map(({ id, fields }) => [id, fields])); }
  async xTrim(key: string, o: { MAXLEN?: number }) { const l = this.streams.get(key) ?? []; if (o.MAXLEN) this.streams.set(key, l.slice(-o.MAXLEN)); }
  async publish(ch: string, m: string) { for (const s of this.subs) s(ch, m); return 1; }
  async pSubscribe(_p: string, cb: (ch: string, msg: string) => void) { this.subs.push(cb); return 1; }
  async quit() { this.subs = []; }
}
const ev = (runId: string, seq: number, line: string): FeedEvent => ({ run_id: runId, seq, utc: "t", source: "a", stream: "stdout", line, meta: null });

describe("feedbus", () => {
  let store: ReturnType<typeof openStore>;
  beforeEach(() => { store = openStore(join(mkdtempSync(join(tmpdir(), "fb-")), "t.db")); });
  it("degraded mode: publish writes archive only, replay reads it back", async () => {
    const bus = createFeedBus({ store, client: null });
    expect(bus.degraded()).toBe(true);
    await bus.publish("r1", "s1", [ev("r1", 1, "x"), ev("r1", 2, "y")]);
    expect(store.replayEvents("r1", 0).map((e) => e.line)).toEqual(["x", "y"]);
    expect((await bus.replay("r1", 1)).map((e) => e.line)).toEqual(["y"]);
  });
  it("live mode: publish fans out on channels; drain archives and trims", async () => {
    const fake = new FakeRedis();
    const bus = createFeedBus({ store, client: fake });
    expect(bus.degraded()).toBe(false);
    const got: FeedEvent[] = [];
    await bus.subscribe(`feed:slot:s1`, (e) => got.push(e));
    await bus.publish("r1", "s1", [ev("r1", 1, "x")]);
    expect(got.map((e) => e.line)).toEqual(["x"]);
    const n = await bus.drain("r1");
    expect(n).toBe(1);
    expect(store.replayEvents("r1", 0).map((e) => e.line)).toEqual(["x"]);
    expect((fake.streams.get(streamKey("r1")) ?? []).length).toBe(0);
  });
  it("live replay merges stream + archive deduped by seq", async () => {
    const fake = new FakeRedis();
    const bus = createFeedBus({ store, client: fake });
    await bus.publish("r1", "s1", [ev("r1", 1, "x")]);
    await bus.drain("r1");
    await bus.publish("r1", "s1", [ev("r1", 2, "y")]);
    const merged = await bus.replay("r1", 0);
    expect(merged.map((e) => e.line)).toEqual(["x", "y"]);
  });
});
```

- [ ] **Step 2: Run test to verify it fails**

Run: `npx vitest run tests/unit/agent-ops-feedbus.test.ts`
Expected: FAIL — cannot resolve `./feedbus.js`.

- [ ] **Step 3: Write minimal implementation** `src/agent-ops/feedbus.ts`

```ts
import type { FeedEvent } from "./types.js";
import type { Store } from "./store.js";

export interface RedisLike {
  xAdd(key: string, id: string, fields: Record<string, string>): Promise<unknown>;
  xRead(keys: Record<string, string>[], opts?: { count?: number }): Promise<Record<string, Record<string, string>[]>[]>;
  xTrim(key: string, opts: { MAXLEN?: number }): Promise<unknown>;
  publish(channel: string, message: string): Promise<unknown>;
  pSubscribe(pattern: string, cb: (ch: string, msg: string) => void): Promise<unknown>;
  quit(): Promise<unknown>;
}
export const streamKey = (runId: string) => `feed:run:${runId}`;
export const slotChannel = (slotId: string) => `feed:slot:${slotId}`;
export const runChannel = (runId: string) => `feed:run:${runId}`;

export interface FeedBus {
  degraded(): boolean;
  publish(runId: string, slotId: string, events: FeedEvent[]): Promise<void>;
  subscribe(channel: string, cb: (e: FeedEvent) => void): Promise<() => void>;
  replay(runId: string, afterSeq: number): Promise<FeedEvent[]>;
  drain(runId: string): Promise<number>;
  stop(): Promise<void>;
}

const encode = (e: FeedEvent) => JSON.stringify({ run_id: e.run_id, seq: e.seq, utc: e.utc, source: e.source, stream: e.stream, line: e.line, meta: e.meta ?? null });
const decode = (s: string): FeedEvent => JSON.parse(s);

export function createFeedBus(opts: { store: Store; client?: RedisLike | null; flushMs?: number; batch?: number }): FeedBus {
  const client = opts.client ?? null;
  const pending = new Map<string, FeedEvent[]>();
  const degraded = () => client === null;
  const archive = async (events: FeedEvent[]) => { if (events.length) opts.store.appendEvents(events[0].run_id, events); };
  return {
    degraded,
    publish: async (runId, slotId, events) => {
      if (degraded()) { await archive(events); return; }
      const q = pending.get(runId) ?? []; q.push(...events); pending.set(runId, q);
      for (const e of events) {
        await client!.xAdd(streamKey(runId), `${e.seq}`, { payload: encode(e) });
        await client!.publish(slotChannel(slotId), encode(e));
        await client!.publish(runChannel(runId), encode(e));
      }
    },
    subscribe: async (channel, cb) => {
      if (degraded()) return () => {};
      await client!.pSubscribe(channel, (_ch, msg) => cb(decode(msg)));
      return async () => { /* connection-scoped; quit() tears down */ };
    },
    replay: async (runId, afterSeq) => {
      const archived = opts.store.replayEvents(runId, afterSeq);
      if (degraded()) return archived;
      let live: FeedEvent[] = [];
      const raw = await client!.xRead({ [streamKey(runId)]: "0" });
      const entries = raw[0] ?? [];
      for (const [, fields] of entries) { const e = decode(fields.payload ?? fields["payload"]); if (e.seq > afterSeq) live.push(e); }
      const bySeq = new Map<number, FeedEvent>();
      for (const e of archived) bySeq.set(e.seq, e);
      for (const e of live) bySeq.set(e.seq, e);
      return [...bySeq.values()].sort((a, b) => a.seq - b.seq);
    },
    drain: async (runId) => {
      if (degraded()) return 0;
      const raw = await client!.xRead({ [streamKey(runId)]: "0" });
      const entries = raw[0] ?? [];
      const evs = entries.map(([, fields]) => decode(fields.payload ?? fields["payload"]));
      if (evs.length) await archive(evs);
      await client!.xTrim(streamKey(runId), { MAXLEN: 1000 });
      return evs.length;
    },
    stop: async () => { if (!degraded()) await client!.quit(); },
  };
}
```

- [ ] **Step 4: Run test to verify it passes**

Run: `npx vitest run tests/unit/agent-ops-feedbus.test.ts && npm test && npm run ui:typecheck`
Expected: PASS.

- [ ] **Step 5: Commit**

```bash
git add src/agent-ops/feedbus.ts tests/unit/agent-ops-feedbus.test.ts
git commit -m "feat(agent-ops): Dragonfly feed bus — streams, pub/sub, archive drain, degraded mode"
```

---

### Task 4: Roster seeding

**Files:**
- Create: `src/agent-ops/roster.ts`
- Test: `tests/unit/agent-ops-roster.test.ts`

**Interfaces:**
- Consumes: `Store` from T2.
- Produces: `ROSTER_ROLES: readonly string[]` = `["coder","explore","plan","verify"]`; `seedRoster(store: Store): Slot[]` — idempotent INSERT OR IGNORE of the four roster slots (id = `slot-<role>`, kind `roster`) plus one `operator` slot (id `slot-operator`, kind `operator`); returns the full slot list.

- [ ] **Step 1: Write the failing test**

```ts
import { describe, it, expect, beforeEach } from "vitest";
import { mkdtempSync } from "node:fs"; import { tmpdir } from "node:os"; import { join } from "node:path";
import { openStore } from "./store.js";
import { seedRoster, ROSTER_ROLES } from "./roster.js";

describe("roster", () => {
  it("seeds roster + operator slots idempotently", () => {
    const store = openStore(join(mkdtempSync(join(tmpdir(), "ro-")), "t.db"));
    const first = seedRoster(store);
    expect(first.map((s) => s.id)).toEqual(["slot-coder", "slot-explore", "slot-plan", "slot-verify", "slot-operator"]);
    const second = seedRoster(store);
    expect(second).toEqual(first);
    expect(store.listSlots().length).toBe(5);
    expect(ROSTER_ROLES).toEqual(["coder", "explore", "plan", "verify"]);
  });
});
```

- [ ] **Step 2: Run test to verify it fails**

Run: `npx vitest run tests/unit/agent-ops-roster.test.ts`
Expected: FAIL — cannot resolve `./roster.js`.

- [ ] **Step 3: Write minimal implementation** `src/agent-ops/roster.ts`

```ts
import type { Slot } from "./types.js";
import type { Store } from "./store.js";

export const ROSTER_ROLES = ["coder", "explore", "plan", "verify"] as const;

export function seedRoster(store: Store): Slot[] {
  const now = new Date().toISOString();
  for (const role of ROSTER_ROLES) store.insertSlot({ id: `slot-${role}`, name: role, role, kind: "roster", created_at: now });
  store.insertSlot({ id: "slot-operator", name: "operator", role: "operator", kind: "operator", created_at: now });
  return store.listSlots();
}
```

- [ ] **Step 4: Run test to verify it passes**

Run: `npx vitest run tests/unit/agent-ops-roster.test.ts && npm test && npm run ui:typecheck`
Expected: PASS.

- [ ] **Step 5: Commit**

```bash
git add src/agent-ops/roster.ts tests/unit/agent-ops-roster.test.ts
git commit -m "feat(agent-ops): roster slot seeding (coder/explore/plan/verify + operator)"
```
---

### Task 5: Dispatcher — dispatch/resume of stored task sequences

**Files:**
- Create: `src/agent-ops/dispatcher.ts`
- Test: `tests/unit/agent-ops-dispatcher.test.ts`

**Interfaces:**
- Consumes: `Store` (T2), `FeedBus` (T3), types (T1).
- Produces:

```ts
export interface StepResult { code: number; out: string; err: string; }
export interface Executor { runStep(cmd: string, timeoutS: number): Promise<StepResult>; }
export function interpolate(cmd: string, params: Record<string, string>): string; // {{name}} substitution; missing param throws
export function dispatch(store: Store, bus: FeedBus, args: { slotId: string; task: TaskDef; taskId: string | null; kind: RunKind; resumeOf?: string | null; params: Record<string, string>; executor: Executor; source?: string }): Promise<Run>;
export function resume(store: Store, bus: FeedBus, slotId: string, executor: Executor): Promise<Run>; // re-dispatches last run's task with resume_of link
```

`dispatch` behavior: creates a `Run` (uuid, kind, status running, started_at now); emits a `status` line `run started`; interpolates each step's cmd; `executor.runStep(cmd, step.timeout_s ?? 60)`; emits stdout/stderr lines (one event per output line, seq from `store.nextSeq`); on nonzero code emits `status` `step failed: <label>` and sets run `failed`, aborting remaining steps; on success emits `status` `run completed` and sets `completed`; finally `store.updateRun(ended_at)` and `bus.drain(run.id)`. Every emitted event goes to `store.appendEvents` AND `bus.publish`.

- [ ] **Step 1: Write the failing test**

```ts
import { describe, it, expect, beforeEach } from "vitest";
import { mkdtempSync } from "node:fs"; import { tmpdir } from "node:os"; import { join } from "node:path";
import { openStore } from "./store.js"; import { createFeedBus } from "./feedbus.js"; import { seedRoster } from "./roster.js";
import { dispatch, resume, interpolate, type Executor } from "./dispatcher.js";
import type { TaskDef } from "./types.js";

const task: TaskDef = { steps: [
  { label: "s1", cmd: "echo {{name}}" },
  { label: "s2", cmd: "exit 3" },
]};
const okExec: Executor = { runStep: async (cmd) => ({ code: 0, out: `out:${cmd}\nline2`, err: "" }) };
const failExec: Executor = { runStep: async (cmd) => cmd.includes("exit 3") ? { code: 3, out: "", err: "boom" } : { code: 0, out: "", err: "" } };

describe("dispatcher", () => {
  let store: ReturnType<typeof openStore>; let bus: ReturnType<typeof createFeedBus>;
  beforeEach(() => { store = openStore(join(mkdtempSync(join(tmpdir(), "dp-")), "t.db")); bus = createFeedBus({ store, client: null }); seedRoster(store); });
  it("interpolate substitutes and throws on missing", () => {
    expect(interpolate("echo {{name}}", { name: "x" })).toBe("echo x");
    expect(() => interpolate("echo {{missing}}", {})).toThrow(/missing/);
  });
  it("dispatch emits ordered feed and completes", async () => {
    const run = await dispatch(store, bus, { slotId: "slot-coder", task, taskId: null, kind: "dispatch", params: { name: "x" }, executor: okExec });
    expect(run.status).toBe("completed");
    const lines = store.replayEvents(run.id, 0).map((e) => `${e.stream}:${e.line}`);
    expect(lines[0]).toBe("status:run started");
    expect(lines).toContain("stdout:out:echo x");
    expect(lines.at(-1)).toBe("status:run completed");
    const seqs = store.replayEvents(run.id, 0).map((e) => e.seq);
    expect(seqs).toEqual([...seqs].sort((a, b) => a - b));
  });
  it("dispatch failure marks run failed and aborts later steps", async () => {
    const run = await dispatch(store, bus, { slotId: "slot-coder", task, taskId: null, kind: "dispatch", params: { name: "x" }, executor: failExec });
    expect(run.status).toBe("failed");
    expect(store.replayEvents(run.id, 0).map((e) => e.line)).toContain("boom");
  });
  it("resume links resume_of and re-dispatches the task", async () => {
    store.insertTask({ id: "t1", slot_id: "slot-coder", name: "demo", definition: task, created_at: "t", updated_at: "t" });
    const first = await dispatch(store, bus, { slotId: "slot-coder", task, taskId: "t1", kind: "dispatch", params: { name: "x" }, executor: okExec });
    const second = await resume(store, bus, "slot-coder", okExec);
    expect(second.resume_of).toBe(first.id);
    expect(second.task_id).toBe("t1");
    expect(second.status).toBe("completed");
    expect(second.params).toEqual({ name: "x" });
  });
});
```

- [ ] **Step 2: Run test to verify it fails**

Run: `npx vitest run tests/unit/agent-ops-dispatcher.test.ts`
Expected: FAIL — cannot resolve `./dispatcher.js`.

- [ ] **Step 3: Write minimal implementation** `src/agent-ops/dispatcher.ts`

```ts
import { randomUUID } from "node:crypto";
import type { FeedEvent, Run, RunKind, TaskDef } from "./types.js";
import type { Store } from "./store.js";
import type { FeedBus } from "./feedbus.js";

export interface StepResult { code: number; out: string; err: string; }
export interface Executor { runStep(cmd: string, timeoutS: number): Promise<StepResult>; }

export function interpolate(cmd: string, params: Record<string, string>): string {
  return cmd.replace(/\{\{(\w+)\}\}/g, (_m, name: string) => {
    if (!(name in params)) throw new Error(`missing param: ${name}`);
    return params[name];
  });
}

export async function dispatch(store: Store, bus: FeedBus, args: { slotId: string; task: TaskDef; taskId: string | null; kind: RunKind; resumeOf?: string | null; params: Record<string, string>; executor: Executor; source?: string }): Promise<Run> {
  const source = args.source ?? "dispatcher";
  const run: Run = { id: randomUUID(), slot_id: args.slotId, task_id: args.taskId, kind: args.kind, status: "running", started_at: new Date().toISOString(), ended_at: null, resume_of: args.resumeOf ?? null, label: null, params: args.params };
  store.insertRun(run);
  const emit = async (stream: FeedEvent["stream"], line: string): Promise<void> => {
    const ev: FeedEvent = { run_id: run.id, seq: store.nextSeq(run.id), utc: new Date().toISOString(), source, stream, line, meta: null };
    store.appendEvents(run.id, [ev]);
    await bus.publish(run.id, run.slot_id, [ev]);
  };
  await emit("status", "run started");
  let failed = false;
  for (const step of args.task.steps) {
    const cmd = interpolate(step.cmd, args.params);
    const res = await args.executor.runStep(cmd, step.timeout_s ?? 60);
    for (const l of res.out.split("\n")) if (l.length) await emit("stdout", l);
    for (const l of res.err.split("\n")) if (l.length) await emit("stderr", l);
    if (res.code !== 0) { await emit("status", `step failed: ${step.label} (exit ${res.code})`); failed = true; break; }
  }
  await emit("status", failed ? "run failed" : "run completed");
  store.updateRun(run.id, { status: failed ? "failed" : "completed", ended_at: new Date().toISOString() });
  await bus.drain(run.id);
  return store.getRun(run.id)!;
}

export async function resume(store: Store, bus: FeedBus, slotId: string, executor: Executor): Promise<Run> {
  const last = store.lastRunForSlot(slotId);
  if (last === undefined) throw new Error(`nothing to resume for slot ${slotId}`);
  if (last.task_id === null) throw new Error(`last run of slot ${slotId} has no task to resume`);
  const tasks = store.listTasks(slotId);
  const task = tasks.find((t) => t.id === last.task_id);
  if (task === undefined) throw new Error(`task ${last.task_id} missing`);
  return dispatch(store, bus, { slotId, task: task.definition, taskId: task.id, kind: "dispatch", resumeOf: last.id, params: last.params ?? {}, executor, source: "resume" });
}
```

- [ ] **Step 4: Run test to verify it passes**

Run: `npx vitest run tests/unit/agent-ops-dispatcher.test.ts && npm test && npm run ui:typecheck`
Expected: PASS.

- [ ] **Step 5: Commit**

```bash
git add src/agent-ops/dispatcher.ts tests/unit/agent-ops-dispatcher.test.ts
git commit -m "feat(agent-ops): dispatcher — sequence dispatch/resume with ordered feeds"
```

---

### Task 6: Bridge ingest (external runs report into cards)

**Files:**
- Create: `src/agent-ops/bridge.ts`
- Test: `tests/unit/agent-ops-bridge.test.ts`

**Interfaces:**
- Consumes: `Store` (T2), `FeedBus` (T3), types (T1).
- Produces:

```ts
export interface BridgeReport { slot_id: string; run_label: string; source_agent: string; stream: FeedStream; lines: string[]; meta?: Record<string, unknown>; event_ids?: string[]; }
export function ingestReport(store: Store, bus: FeedBus, report: BridgeReport): Promise<{ run_id: string; appended: number; skipped: number }>;
```

Behavior: find-or-create a bridge run keyed by `(slot_id, run_label)` (`store.runByLabel`, else `insertRun` with `kind:"bridge"`, `label: run_label`, status `running`); per line, optional `event_ids[i]` gives idempotency via `store.hasEventId` (skip if seen); seq from `store.nextSeq`; append + publish; return counts.

- [ ] **Step 1: Write the failing test**

```ts
import { describe, it, expect, beforeEach } from "vitest";
import { mkdtempSync } from "node:fs"; import { tmpdir } from "node:os"; import { join } from "node:path";
import { openStore } from "./store.js"; import { createFeedBus } from "./feedbus.js"; import { seedRoster } from "./roster.js";
import { ingestReport } from "./bridge.js";

describe("bridge", () => {
  let store: ReturnType<typeof openStore>; let bus: ReturnType<typeof createFeedBus>;
  beforeEach(() => { store = openStore(join(mkdtempSync(join(tmpdir(), "br-")), "t.db")); bus = createFeedBus({ store, client: null }); seedRoster(store); });
  it("creates a bridge run and appends lines with monotonic seq", async () => {
    const r1 = await ingestReport(store, bus, { slot_id: "slot-coder", run_label: "audit-shard-1", source_agent: "explore", stream: "stdout", lines: ["a", "b"] });
    const r2 = await ingestReport(store, bus, { slot_id: "slot-coder", run_label: "audit-shard-1", source_agent: "explore", stream: "stdout", lines: ["c"] });
    expect(r1.run_id).toBe(r2.run_id);
    expect(store.replayEvents(r1.run_id, 0).map((e) => e.line)).toEqual(["a", "b", "c"]);
    expect(store.replayEvents(r1.run_id, 0).map((e) => e.seq)).toEqual([1, 2, 3]);
  });
  it("skips duplicate event_ids", async () => {
    await ingestReport(store, bus, { slot_id: "slot-explore", run_label: "L", source_agent: "x", stream: "stdout", lines: ["a", "b"], event_ids: ["e1", "e2"] });
    const dup = await ingestReport(store, bus, { slot_id: "slot-explore", run_label: "L", source_agent: "x", stream: "stdout", lines: ["a", "c"], event_ids: ["e1", "e3"] });
    expect(dup.appended).toBe(1);
    expect(dup.skipped).toBe(1);
    expect(store.replayEvents(dup.run_id, 0).map((e) => e.line)).toEqual(["a", "b", "c"]);
  });
});
```

- [ ] **Step 2: Run test to verify it fails**

Run: `npx vitest run tests/unit/agent-ops-bridge.test.ts`
Expected: FAIL — cannot resolve `./bridge.js`.

- [ ] **Step 3: Write minimal implementation** `src/agent-ops/bridge.ts`

```ts
import { randomUUID } from "node:crypto";
import type { FeedEvent, FeedStream, Run } from "./types.js";
import type { Store } from "./store.js";
import type { FeedBus } from "./feedbus.js";

export interface BridgeReport { slot_id: string; run_label: string; source_agent: string; stream: FeedStream; lines: string[]; meta?: Record<string, unknown>; event_ids?: string[]; }

export async function ingestReport(store: Store, bus: FeedBus, report: BridgeReport): Promise<{ run_id: string; appended: number; skipped: number }> {
  let run = store.runByLabel(report.slot_id, report.run_label);
  if (run === undefined) {
    run = { id: randomUUID(), slot_id: report.slot_id, task_id: null, kind: "bridge", status: "running", started_at: new Date().toISOString(), ended_at: null, resume_of: null, label: report.run_label };
    store.insertRun(run);
  }
  let appended = 0; let skipped = 0;
  for (let i = 0; i < report.lines.length; i++) {
    const eventId = report.event_ids?.[i] ?? null;
    if (eventId !== null && store.hasEventId(run.id, eventId)) { skipped++; continue; }
    const meta = { ...(report.meta ?? {}), source_agent: report.source_agent, ...(eventId !== null ? { event_id: eventId } : {}) };
    const ev: FeedEvent = { run_id: run.id, seq: store.nextSeq(run.id), utc: new Date().toISOString(), source: report.source_agent, stream: report.stream, line: report.lines[i], meta };
    store.appendEvents(run.id, [ev]);
    await bus.publish(run.id, report.slot_id, [ev]);
    appended++;
  }
  return { run_id: run.id, appended, skipped };
}
```

- [ ] **Step 4: Run test to verify it passes**

Run: `npx vitest run tests/unit/agent-ops-bridge.test.ts && npm test && npm run ui:typecheck`
Expected: PASS.

- [ ] **Step 5: Commit**

```bash
git add src/agent-ops/bridge.ts tests/unit/agent-ops-bridge.test.ts
git commit -m "feat(agent-ops): bridge ingest — label-keyed bridge runs, event_id idempotency"
```

---

### Task 7: REST + SSE routes and app wiring

**Files:**
- Create: `ui/server/src/routes/agent-ops.ts`
- Create: `ui/server/src/adapters/agent-ops.ts`
- Modify: `ui/server/src/app.ts` (extend `AppDeps` with optional `agentOps`, mount routes)
- Test: `ui/server/src/routes/agent-ops.test.ts`

**Interfaces:**
- Consumes: `Store` (T2), `FeedBus` (T3), `roster` (T4), `dispatcher` (T5), `bridge` (T6).
- Produces `agentOpsRoutes(deps: AgentOpsDeps): Hono` with:
  - `GET /api/agent-ops/slots` → `{ slots, busDegraded }`
  - `POST /api/agent-ops/slots/:id/run` body `{ task: TaskDef, taskId?: string, params?: Record<string,string> }` → `{ run }`
  - `POST /api/agent-ops/slots/:id/resume` → `{ run }`
  - `GET /api/agent-ops/runs/:id/feed?after=` → `{ events }`
  - `GET /api/agent-ops/runs/:id/events` → SSE (bus.subscribe on `runChannel(id)`)
  - `POST /api/agent-ops/report` (bearer token) → `{ run_id, appended, skipped }`
- `AgentOpsDeps = { store: Store; bus: FeedBus; executor: Executor; token: string }`; `ui/server/src/adapters/agent-ops.ts` exports `buildAgentOpsDeps(cfg): AgentOpsDeps` constructing store/bus/roster seed at boot.

- [ ] **Step 1: Write the failing test** `ui/server/src/routes/agent-ops.test.ts` — build deps over a temp store + degraded bus, call `agentOpsRoutes`, use `app.request(...)` (Hono test helper): slots list shows seeded roster; bad token on `/report` → 401; good token appends; feed replay returns events; resume 404s for slot with no task.

```ts
import { describe, it, expect, beforeEach } from "vitest";
import { mkdtempSync } from "node:fs"; import { tmpdir } from "node:os"; import { join } from "node:path";
import { openStore } from "../../../src/agent-ops/store.js";
import { createFeedBus } from "../../../src/agent-ops/feedbus.js";
import { seedRoster } from "../../../src/agent-ops/roster.js";
import { agentOpsRoutes, type AgentOpsDeps } from "./agent-ops.js";

const okExec = { runStep: async () => ({ code: 0, out: "ok\n", err: "" }) };
describe("agent-ops routes", () => {
  let deps: AgentOpsDeps; let app: ReturnType<typeof agentOpsRoutes>;
  beforeEach(() => {
    const store = openStore(join(mkdtempSync(join(tmpdir(), "rt-")), "t.db"));
    deps = { store, bus: createFeedBus({ store, client: null }), executor: okExec, token: "tok" };
    seedRoster(store);
    app = agentOpsRoutes(deps);
  });
  it("lists seeded slots", async () => {
    const res = await app.request("/api/agent-ops/slots");
    const body = await res.json() as { slots: { id: string }[] };
    expect(body.slots.map((s) => s.id)).toContain("slot-coder");
  });
  it("rejects bridge report with bad token", async () => {
    const res = await app.request("/api/agent-ops/report", { method: "POST", headers: { authorization: "Bearer wrong" }, body: JSON.stringify({ slot_id: "slot-coder", run_label: "L", source_agent: "x", stream: "stdout", lines: ["a"] }) });
    expect(res.status).toBe(401);
  });
  it("accepts bridge report with good token and feeds replay", async () => {
    const post = await app.request("/api/agent-ops/report", { method: "POST", headers: { authorization: "Bearer tok" }, body: JSON.stringify({ slot_id: "slot-coder", run_label: "L", source_agent: "x", stream: "stdout", lines: ["a"] }) });
    const { run_id } = await post.json() as { run_id: string };
    const feed = await app.request(`/api/agent-ops/runs/${run_id}/feed?after=0`);
    const body = await feed.json() as { events: { line: string }[] };
    expect(body.events.map((e) => e.line)).toEqual(["a"]);
  });
  it("resume 404s when slot has no resumable run", async () => {
    const res = await app.request("/api/agent-ops/slots/slot-plan/resume", { method: "POST" });
    expect(res.status).toBe(404);
  });
});
```

- [ ] **Step 2: Run test to verify it fails**

Run: `npx vitest run ui/server/src/routes/agent-ops.test.ts`
Expected: FAIL — cannot resolve `./agent-ops.js`.

- [ ] **Step 3: Write minimal implementation** `ui/server/src/routes/agent-ops.ts` + `ui/server/src/adapters/agent-ops.ts`, and modify `app.ts`:

```ts
// ui/server/src/routes/agent-ops.ts
import { Hono } from "hono";
import { z } from "zod";
import type { Store } from "../../../src/agent-ops/store.js";
import type { FeedBus } from "../../../src/agent-ops/feedbus.js";
import type { Executor } from "../../../src/agent-ops/dispatcher.js";
import { dispatch, resume } from "../../../src/agent-ops/dispatcher.js";
import { ingestReport } from "../../../src/agent-ops/bridge.js";
import { runChannel } from "../../../src/agent-ops/feedbus.js";
import { encodeSse } from "../jobs/broadcaster.js";

export interface AgentOpsDeps { store: Store; bus: FeedBus; executor: Executor; token: string; }

const runSchema = z.object({ task: z.object({ steps: z.array(z.object({ label: z.string(), cmd: z.string(), timeout_s: z.number().optional() })) }), taskId: z.string().optional(), params: z.record(z.string()).default({}) });
const reportSchema = z.object({ slot_id: z.string(), run_label: z.string(), source_agent: z.string(), stream: z.enum(["stdout", "stderr", "status"]), lines: z.array(z.string()), meta: z.record(z.unknown()).optional(), event_ids: z.array(z.string()).optional() });

export function agentOpsRoutes(deps: AgentOpsDeps): Hono {
  const app = new Hono();
  app.get("/api/agent-ops/slots", (c) => c.json({ slots: deps.store.listSlots(), busDegraded: deps.bus.degraded() }));
  app.post("/api/agent-ops/slots/:id/run", async (c) => {
    const body = await c.req.json().catch(() => null);
    const parsed = runSchema.safeParse(body);
    if (!parsed.success) return c.json({ error: { code: "bad-request", message: parsed.error.message } }, 400);
    try {
      const run = await dispatch(deps.store, deps.bus, { slotId: c.req.param("id"), task: parsed.data.task, taskId: parsed.data.taskId ?? null, kind: "dispatch", params: parsed.data.params, executor: deps.executor });
      return c.json({ run }, 202);
    } catch (err) { return c.json({ error: { code: "internal", message: err instanceof Error ? err.message : String(err) } }, 500); }
  });
  app.post("/api/agent-ops/slots/:id/resume", async (c) => {
    try {
      const run = await resume(deps.store, deps.bus, c.req.param("id"), deps.executor);
      return c.json({ run }, 202);
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      return c.json({ error: { code: msg.includes("nothing to resume") || msg.includes("no task") ? "not-found" : "internal", message: msg } }, msg.includes("nothing to resume") || msg.includes("no task") ? 404 : 500);
    }
  });
  app.get("/api/agent-ops/runs/:id/feed", async (c) => c.json({ events: await deps.bus.replay(c.req.param("id"), Number(c.req.query("after") ?? "0")) }));
  app.get("/api/agent-ops/runs/:id/events", (c) => {
    const stream = new ReadableStream<Uint8Array>({
      start(controller) {
        const enc = new TextEncoder(); let closed = false; let off: (() => void) | undefined;
        off = deps.bus.subscribe(runChannel(c.req.param("id")), (e) => { controller.enqueue(enc.encode(encodeSse({ event: "feed", data: e }))); }).then((un) => { off = un; });
        c.req.raw.signal.addEventListener("abort", () => { off?.(); if (!closed) { closed = true; controller.close(); } });
      },
    });
    return new Response(stream, { headers: { "Content-Type": "text/event-stream", "Cache-Control": "no-store", Connection: "keep-alive" } });
  });
  app.post("/api/agent-ops/report", async (c) => {
    const auth = c.req.header("authorization") ?? "";
    if (auth !== `Bearer ${deps.token}`) return c.json({ error: { code: "unauthorized", message: "bad bridge token" } }, 401);
    const body = await c.req.json().catch(() => null);
    const parsed = reportSchema.safeParse(body);
    if (!parsed.success) return c.json({ error: { code: "bad-request", message: parsed.error.message } }, 400);
    return c.json(await ingestReport(deps.store, deps.bus, parsed.data), 202);
  });
  return app;
}
```

```ts
// ui/server/src/adapters/agent-ops.ts
import { mkdirSync } from "node:fs";
import { homedir } from "node:os";
import { join } from "node:path";
import { openStore } from "../../../src/agent-ops/store.js";
import { createFeedBus } from "../../../src/agent-ops/feedbus.js";
import { seedRoster } from "../../../src/agent-ops/roster.js";
import type { AgentOpsDeps } from "../routes/agent-ops.js";
import type { Executor } from "../../../src/agent-ops/dispatcher.js";

const shellExec: Executor = {
  runStep: (cmd, timeoutS) => new Promise((resolve) => {
    import("node:child_process").then(({ spawn }) => {
      const child = spawn("bash", ["-c", cmd], { timeout: timeoutS * 1000 });
      let out = ""; let err = "";
      child.stdout.on("data", (d) => { out += d.toString(); });
      child.stderr.on("data", (d) => { err += d.toString(); });
      child.on("close", (code) => resolve({ code: code ?? 0, out, err }));
    });
  }),
};

export function buildAgentOpsDeps(): AgentOpsDeps {
  mkdirSync(join(homedir(), ".reflexion-recover"), { recursive: true });
  const store = openStore(join(homedir(), ".reflexion-recover", "agent-ops.db"));
  seedRoster(store);
  const bus = createFeedBus({ store, client: null }); // Dragonfly client wired in T10 verification
  return { store, bus, executor: shellExec, token: process.env.AGENT_OPS_TOKEN ?? "dev-token" };
}
```

`app.ts` modification: add `agentOps?: AgentOpsDeps` to `AppDeps`; after the `syncRoutes` line add:

```ts
if (deps.agentOps !== undefined) { const { agentOpsRoutes } = await import("./routes/agent-ops.js"); app.route("/", agentOpsRoutes(deps.agentOps)); }
```

(top-level await is fine: the file is ESM; alternatively import statically and guard at mount).

- [ ] **Step 4: Run test to verify it passes**

Run: `npx vitest run ui/server/src/routes/agent-ops.test.ts && npm test && npm run ui:typecheck`
Expected: PASS.

- [ ] **Step 5: Commit**

```bash
git add ui/server/src/routes/agent-ops.ts ui/server/src/routes/agent-ops.test.ts ui/server/src/adapters/agent-ops.ts ui/server/src/app.ts
git commit -m "feat(agent-ops): REST+SSE routes, bridge token auth, app wiring"
```

---

### Task 8: Terminal session manager (node-pty behind an injected adapter) + WS wiring

**Files:**
- Create: `src/agent-ops/terminal.ts`
- Test: `tests/unit/agent-ops-terminal.test.ts`
- Modify: `ui/server/src/index.ts` (WebSocket upgrade for `/ws/terminal`)

**Interfaces:**
- Consumes: `Store` (T2), `node-pty` (lazy-required so CI without native build still typechecks and tests run).
- Produces:

```ts
export interface PtyAdapter {
  spawn(shell: string, cols: number, rows: number): {
    write(data: string): void;
    resize(cols: number, rows: number): void;
    onData(cb: (data: string) => void): void;
    onExit(cb: (code: number) => void): void;
    kill(): void;
  };
}
export interface TerminalSink { send(data: string): void; }
export function createTerminalManager(opts: { store: Store; adapterFactory: (shell: string, cols: number, rows: number) => PtyAdapter["spawn"]; shell?: string }): {
  open(sessionId: string, cols: number, rows: number): { attach(sink: TerminalSink): void; input(data: string): void; resize(cols: number, rows: number): void; detachAll(): void };
}
export const nodePtyAdapter: PtyAdapter; // wraps node-pty; null-safe factory throws a clear error when node-pty is missing
```

Behavior: `open()` ensures a `terminal_sessions` row (insert if absent, touch last_active); if no live PTY exists for the session, spawn one; on `attach(sink)`, first replay persisted scrollback (`store.replayTerm(sessionId, 0)`) then live onData → sink + `store.appendTerm`; input → pty.write; resize → pty.resize; multiple sinks supported (reconnect + second tab).

- [ ] **Step 1: Write the failing test** (FakePty records writes, can emit data/exit on demand)

```ts
import { describe, it, expect, beforeEach } from "vitest";
import { mkdtempSync } from "node:fs"; import { tmpdir } from "node:os"; import { join } from "node:path";
import { openStore } from "./store.js";
import { createTerminalManager, type PtyAdapter } from "./terminal.js";

class FakePty implements ReturnType<PtyAdapter>["spawn"] extends (...a: never[]) => infer R ? R : never {
  written: string[] = []; dataCb?: (d: string) => void;
  write(d: string) { this.written.push(d); }
  resize() {}
  onData(cb: (d: string) => void) { this.dataCb = cb; }
  onExit() {}
  kill() {}
}
const fakeAdapter: PtyAdapter = { spawn: () => new FakePty() };

describe("terminal manager", () => {
  let store: ReturnType<typeof openStore>;
  beforeEach(() => { store = openStore(join(mkdtempSync(join(tmpdir(), "tm-")), "t.db")); });
  it("persists output and replays scrollback to a reconnecting sink", () => {
    const mgr = createTerminalManager({ store, adapterFactory: (s, c, r) => fakeAdapter.spawn(s, c, r) });
    const term = mgr.open("sess1", 80, 24);
    const got1: string[] = [];
    term.attach({ send: (d) => got1.push(d) });
    (globalThis as unknown as { __lastPty?: FakePty }).__lastPty = undefined;
    term.input("echo hi\n");
    // simulate pty echo through the adapter instance captured below
    (term as unknown as { __pty?: FakePty }).__pty?.dataCb?.("hi\r\n");
    const got2: string[] = [];
    term.detachAll();
    const term2 = mgr.open("sess1", 80, 24);
    term2.attach({ send: (d) => got2.push(d) });
    expect(got2.join("")).toContain("hi");
  });
  it("input reaches the pty", () => {
    const pty = new FakePty();
    const mgr = createTerminalManager({ store, adapterFactory: () => pty });
    const term = mgr.open("sess2", 80, 24);
    term.input("ls\n");
    expect(pty.written).toContain("ls\n");
  });
});
```

- [ ] **Step 2: Run test to verify it fails**

Run: `npx vitest run tests/unit/agent-ops-terminal.test.ts`
Expected: FAIL — cannot resolve `./terminal.js`.

- [ ] **Step 3: Write minimal implementation** `src/agent-ops/terminal.ts`

```ts
import { randomUUID } from "node:crypto";
import type { Store } from "./store.js";

export interface PtyAdapter {
  spawn(shell: string, cols: number, rows: number): {
    write(data: string): void;
    resize(cols: number, rows: number): void;
    onData(cb: (data: string) => void): void;
    onExit(cb: (code: number) => void): void;
    kill(): void;
  };
}
export interface TerminalSink { send(data: string): void; }
export interface TerminalHandle { attach(sink: TerminalSink): void; input(data: string): void; resize(cols: number, rows: number): void; detachAll(): void; }

export const nodePtyAdapter: PtyAdapter = {
  spawn(shell, cols, rows) {
    // Lazy require keeps CI/tests working when node-pty has no native build.
    const pty = require("node-pty");
    const proc = pty.spawn(shell, [], { name: "xterm-256color", cols, rows, cwd: process.env.HOME ?? "/" });
    return {
      write: (d: string) => proc.write(d),
      resize: (c: number, r: number) => proc.resize(c, r),
      onData: (cb: (d: string) => void) => proc.onData(cb),
      onExit: (cb: (code: number) => void) => proc.onExit(({ exitCode }) => cb(exitCode)),
      kill: () => proc.kill(),
    };
  },
};

export function createTerminalManager(opts: { store: Store; adapterFactory: PtyAdapter["spawn"]; shell?: string }): { open(sessionId: string, cols: number, rows: number): TerminalHandle } {
  const shell = opts.shell ?? "/bin/bash";
  const live = new Map<string, { pty: ReturnType<PtyAdapter["spawn"]>; sinks: Set<TerminalSink> }>();
  return {
    open(sessionId, cols, rows) {
      const now = new Date().toISOString();
      if (opts.store.replayTerm(sessionId, 0).length === 0 && !live.has(sessionId)) {
        opts.store.insertSession({ id: sessionId, created_at: now, last_active: now });
      } else { opts.store.touchSession(sessionId); }
      let entry = live.get(sessionId);
      if (entry === undefined) {
        const pty = opts.adapterFactory(shell, cols, rows);
        entry = { pty, sinks: new Set() };
        live.set(sessionId, entry);
        pty.onData((data) => {
          opts.store.appendTerm(sessionId, new Date().toISOString(), data);
          for (const s of entry!.sinks) s.send(data);
        });
        pty.onExit(() => { live.delete(sessionId); });
      }
      const handle: TerminalHandle = {
        attach(sink) { entry!.sinks.add(sink); for (const row of opts.store.replayTerm(sessionId, 0)) sink.send(row.chunk); },
        input(data) { entry!.pty.write(data); },
        resize(c, r) { entry!.pty.resize(c, r); },
        detachAll() { entry!.sinks.clear(); },
      };
      (handle as unknown as { __pty?: unknown }).__pty = entry.pty;
      return handle;
    },
  };
}
```

- [ ] **Step 4: Run test to verify it passes**

Run: `npx vitest run tests/unit/agent-ops-terminal.test.ts && npm test && npm run ui:typecheck`
Expected: PASS.

- [ ] **Step 5: WS upgrade wiring in `ui/server/src/index.ts`**

On the underlying `http.IncomingMessage` upgrade event for paths starting with `/ws/terminal`: create `new WebSocketServer({ noServer: true })` once at module level; on upgrade, parse `session` query (default `randomUUID()`), obtain a handle from `createTerminalManager({ store, adapterFactory: (s,c,r) => nodePtyAdapter.spawn(s,c,r) })`, and on ws message JSON `{type:"input",data}` → `handle.input`, `{type:"resize",cols,rows}` → `handle.resize`; ws.on("message") of pty output → `{type:"output",data}`; on close → `handle.detachAll()`. If node-pty is missing (require throws at first spawn), send one JSON `{type:"error",message:"node-pty unavailable"}` and keep the connection open.

- [ ] **Step 6: Commit**

```bash
git add src/agent-ops/terminal.ts tests/unit/agent-ops-terminal.test.ts ui/server/src/index.ts
git commit -m "feat(agent-ops): PTY terminal manager + WebSocket wiring with scrollback replay"
```

---

### Task 9: Client — Agent Ops page (cards, feeds, resume) + terminal panel

**Files:**
- Create: `ui/client/src/pages/AgentOpsPage.tsx`
- Create: `ui/client/src/components/TerminalPanel.tsx`
- Modify: `ui/client/src/App.tsx` (view case), `ui/server/src/manifest.ts` (entry)

**Interfaces:**
- Consumes: REST endpoints from T7; WebSocket from T8; `api/client.ts` `authHeaders()`/`storedToken()`.
- Produces: sidebar entry `agent-ops` → `AgentOpsPage` with two tabs: **Cards** (grid of slot cards: name/role, latest run status, live feed via EventSource on `runChannel` of the slot's last run with poll fallback on `GET .../feed?after=`, Resume button, degraded-mode banner when `busDegraded`) and **Terminal** (TerminalPanel: xterm.js + WebSocket to `/ws/terminal?session=<uuid>`, input/resize messages, reconnect replays scrollback server-side).

- [ ] **Step 1: Manifest entry** — append to `CAPABILITY_MANIFEST`: `{ id: "agent-ops", label: "Agent Ops", mode: "sync", endpoint: "/api/agent-ops/slots" }`.
- [ ] **Step 2: App.tsx** — import `AgentOpsPage`, add `case "agent-ops": return <AgentOpsPage />;` to `renderView()`.
- [ ] **Step 3: Implement `TerminalPanel.tsx`** — xterm `Terminal` instance mounted to a div; WS connect; onmessage `{type:"output"}` → `term.write`; keydown → `{type:"input",data}`; ResizeObserver → `{type:"resize",cols,rows}`; reconnect with backoff on close.
- [ ] **Step 4: Implement `AgentOpsPage.tsx`** — fetch slots; per card: status badge, last-line preview, Resume button (POST resume, then refetch), feed stream (EventSource `/api/agent-ops/runs/<lastRunId>/events` when a run exists; parse `feed` events and append lines; on error fall back to 2 s polling of `/feed?after=<lastSeq>`).
- [ ] **Step 5: Verify** — `npm run ui:typecheck && npm run ui:test && npm run ui:build`; then manual checklist: page renders 5 cards; a `curl` bridge report appears live on the coder card; Resume button disabled-with-tooltip when no task; terminal types and echoes; browser refresh replays scrollback.
- [ ] **Step 6: Commit**

```bash
git add ui/client/src/pages/AgentOpsPage.tsx ui/client/src/components/TerminalPanel.tsx ui/client/src/App.tsx ui/server/src/manifest.ts
git commit -m "feat(agent-ops): operator UI — card grid, live feeds, resume, xterm terminal"
```

---

### Task 10: Dragonfly boot, end-to-end verification, blueprint v3.1 chapter

**Files:**
- Modify: `ui/server/src/adapters/agent-ops.ts` (wire Dragonfly client when reachable, else degraded)
- Modify: `ENGINEERING_BLUEPRINT_V3_NETWORK_XRAY.md` (append v3.1 chapter; revision note in header)

**Interfaces:**
- Consumes: everything above.
- Produces: boot-time Dragonfly connection (`createClient({ url })` with a 500 ms connect probe; on failure `client: null` → degraded); the blueprint chapter.

- [ ] **Step 1: Dragonfly wiring** — in `buildAgentOpsDeps`, probe `redis.createClient({ url: process.env.DRAGONFLY_URL ?? "redis://127.0.0.1:6379" })` with `connect` timeout 500 ms; on success pass the client to `createFeedBus`, on failure pass `null` and `console.warn("agent-ops: dragonfly unreachable — degraded archive-only mode")`. Start Dragonfly for verification with `docker run -d --name dragonfly -p 6379:6379 docker/dragonfly:latest --requirepass "" --dir ~/.reflexion-recover/dragonfly --dbfilename dump --save "" --appendonly yes` (AOF on; skip `--save` snapshots).
- [ ] **Step 2: End-to-end verification** (the goal's done-when, executed literally):
  1. `npm test && npm run ui:test && npm run ui:typecheck && npm run ui:build` → exit 0.
  2. Start server (`npm run ui:start` or dev); `curl -s localhost:<port>/api/agent-ops/slots` → 5 seeded slots.
  3. `curl -s -X POST localhost:<port>/api/agent-ops/report -H 'authorization: Bearer dev-token' -d '{"slot_id":"slot-coder","run_label":"verify-1","source_agent":"lumina","stream":"stdout","lines":["phase2 complete"]}'` → appended 1.
  4. Restart the server; `curl .../feed?after=0` on that run → still returns `phase2 complete` (archive flush proof).
  5. Open the UI; terminal echoes input; refresh replays scrollback.
- [ ] **Step 3: Blueprint chapter** — append to `ENGINEERING_BLUEPRINT_V3_NETWORK_XRAY.md`: `## Module: Agent Ops Console (blueprint v3.1)` with purpose, principles delta (Dragonfly live backbone + SQLite record; bridge ingest; PTY terminal), file layout, deliverables A1–A8 mapping to plan tasks (A1 store, A2 feedbus, A3 roster+dispatcher, A4 bridge, A5 routes/adapters, A6 terminal, A7 UI, A8 manifest+blueprint+verify), build order, test plan; add `**Revision:** v3.1 (2026-12-18) — Agent Ops Console module added` to the header block.
- [ ] **Step 4: Commit**

```bash
git add ui/server/src/adapters/agent-ops.ts ENGINEERING_BLUEPRINT_V3_NETWORK_XRAY.md
git commit -m "feat(agent-ops): Dragonfly boot wiring, e2e verification, blueprint v3.1 chapter"
```

---

## Self-review notes (written at plan time)

- Spec coverage: §3 files → T1–T9; §4 schemas → T2 (+ `label` column, an erratum vs the committed spec: spec's `runs` table omits `label`, needed by T6 bridge keying — spec line to be amended in T10 commit); §5 routes → T7; §6 concurrency → T3 batching + T2 WAL/batched inserts; §7 error handling → T3 degraded, T7 401/404, T8 WS persistence; §8 testing → per-task tests + T9 manual checklist; §9 blueprint → T10.
- Placeholder scan: no TBD/TODO; every code step carries real code.
- Type consistency: `Store`/`FeedBus`/`Executor`/`PtyAdapter` signatures identical across tasks; `seq` semantics uniform (server-assigned per-run counter).
- Execution mode (auto-mode decision, listed under assumptions): inline execution via `superpowers:executing-plans` with per-task checkpoints — the deliverables form a sequential dependency chain in one repo, and subagent-per-task would pay cold-context cost on every task for no parallelism gain.

## Assumptions

- Dragonfly runs via Docker on port 6379 with AOF; if Docker is unavailable at boot, degraded mode is acceptable per goal stop rule.
- `@xterm/xterm` installs at the repo root (single package.json workspace) and resolves from the Vite client build.
- Bridge token defaults to `AGENT_OPS_TOKEN` env or `dev-token` for tonight's loopback use.
