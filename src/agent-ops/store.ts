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

type RunRow = Omit<Run, "params"> & { params: string | null };

export function openStore(path: string): Store {
  const db = new Database(path);
  db.pragma("journal_mode = WAL");
  db.pragma("foreign_keys = ON");
  db.exec(`
    CREATE TABLE IF NOT EXISTS slots (id TEXT PRIMARY KEY, name TEXT NOT NULL, role TEXT NOT NULL, kind TEXT NOT NULL DEFAULT 'roster', created_at TEXT NOT NULL);
    CREATE TABLE IF NOT EXISTS tasks (id TEXT PRIMARY KEY, slot_id TEXT NOT NULL REFERENCES slots(id), name TEXT NOT NULL, definition JSON NOT NULL, created_at TEXT NOT NULL, updated_at TEXT NOT NULL);
    CREATE TABLE IF NOT EXISTS runs (id TEXT PRIMARY KEY, slot_id TEXT NOT NULL REFERENCES slots(id), task_id TEXT REFERENCES tasks(id), kind TEXT NOT NULL CHECK(kind IN ('dispatch','bridge')), status TEXT NOT NULL CHECK(status IN ('running','stopped','failed','completed')), started_at TEXT NOT NULL, ended_at TEXT, resume_of TEXT REFERENCES runs(id), label TEXT, params JSON);
    CREATE TABLE IF NOT EXISTS events (id INTEGER PRIMARY KEY AUTOINCREMENT, run_id TEXT NOT NULL, seq INTEGER NOT NULL, utc TEXT NOT NULL, source TEXT NOT NULL, stream TEXT NOT NULL, line TEXT NOT NULL, meta JSON, UNIQUE(run_id, seq));
    CREATE TABLE IF NOT EXISTS terminal_sessions (id TEXT PRIMARY KEY, created_at TEXT NOT NULL, last_active TEXT NOT NULL);
    CREATE TABLE IF NOT EXISTS terminal_output (session_id TEXT NOT NULL, seq INTEGER NOT NULL, utc TEXT NOT NULL, chunk TEXT NOT NULL, PRIMARY KEY(session_id, seq));
  `);
  const runCols = "id, slot_id, task_id, kind, status, started_at, ended_at, resume_of, label, params";
  const rowToRun = (row: RunRow | undefined): Run | undefined =>
    row === undefined ? undefined : { ...row, params: row.params ? (JSON.parse(row.params) as Record<string, string>) : null };
  return {
    insertSlot: (s) => db.prepare("INSERT OR IGNORE INTO slots (id,name,role,kind,created_at) VALUES (?,?,?,?,?)").run(s.id, s.name, s.role, s.kind, s.created_at),
    listSlots: () => db.prepare("SELECT id,name,role,kind,created_at FROM slots ORDER BY created_at").all() as Slot[],
    insertTask: (t) => db.prepare("INSERT INTO tasks (id,slot_id,name,definition,created_at,updated_at) VALUES (?,?,?,?,?,?)").run(t.id, t.slot_id, t.name, JSON.stringify(t.definition), t.created_at, t.updated_at),
    listTasks: (slotId) => ((slotId ? db.prepare("SELECT id,slot_id,name,definition,created_at,updated_at FROM tasks WHERE slot_id=?").all(slotId) : db.prepare("SELECT id,slot_id,name,definition,created_at,updated_at FROM tasks").all()) as (Omit<Task, "definition"> & { definition: string })[]).map((r) => ({ ...r, definition: JSON.parse(r.definition) as Task["definition"] })) as Task[],
    insertRun: (r) => db.prepare("INSERT INTO runs (id,slot_id,task_id,kind,status,started_at,ended_at,resume_of,label,params) VALUES (?,?,?,?,?,?,?,?,?,?)").run(r.id, r.slot_id, r.task_id, r.kind, r.status, r.started_at, r.ended_at, r.resume_of, r.label, r.params ? JSON.stringify(r.params) : null),
    getRun: (id) => rowToRun(db.prepare(`SELECT ${runCols} FROM runs WHERE id=?`).get(id) as RunRow | undefined),
    updateRun: (id, patch) => {
      const sets: string[] = []; const vals: unknown[] = [];
      if (patch.status !== undefined) { sets.push("status=?"); vals.push(patch.status); }
      if (patch.ended_at !== undefined) { sets.push("ended_at=?"); vals.push(patch.ended_at); }
      if (sets.length) db.prepare(`UPDATE runs SET ${sets.join(",")} WHERE id=?`).run(...vals, id);
    },
    lastRunForSlot: (slotId) => rowToRun(db.prepare(`SELECT ${runCols} FROM runs WHERE slot_id=? ORDER BY started_at DESC, id DESC LIMIT 1`).get(slotId) as RunRow | undefined),
    runByLabel: (slotId, label) => rowToRun(db.prepare(`SELECT ${runCols} FROM runs WHERE slot_id=? AND label=? AND kind='bridge'`).get(slotId, label) as RunRow | undefined),
    nextSeq: (runId) => { const r = db.prepare("SELECT COALESCE(MAX(seq),0)+1 AS n FROM events WHERE run_id=?").get(runId) as { n: number }; return r.n; },
    appendEvents: (runId, events) => {
      const ins = db.prepare("INSERT OR IGNORE INTO events (run_id,seq,utc,source,stream,line,meta) VALUES (?,?,?,?,?,?,?)");
      const tx = db.transaction((evs: FeedEvent[]) => { for (const e of evs) ins.run(runId, e.seq, e.utc, e.source, e.stream, e.line, e.meta ? JSON.stringify(e.meta) : null); });
      tx(events);
    },
    replayEvents: (runId, afterSeq) => (db.prepare("SELECT run_id,seq,utc,source,stream,line,meta FROM events WHERE run_id=? AND seq>? ORDER BY seq").all(runId, afterSeq) as (Omit<FeedEvent, "meta"> & { meta: string | null })[]).map((r) => ({ ...r, meta: r.meta ? (JSON.parse(r.meta) as Record<string, unknown>) : null })) as FeedEvent[],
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