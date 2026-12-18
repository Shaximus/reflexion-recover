# Agent Ops Console — Design Spec

**Date:** 2026-12-18 · **Status:** approved through brainstorming (sections 1/2 and 2/2 with storage revision)
**Project:** `reflexion-recover` (`/home/shax/Projects/tools/crypto-recovery/`)
**Goal context:** tonight's build — a mission-control view of autonomous agent testing, per-agent persistent feeds, resumable task cards, and a working web terminal, integrated into the existing app and documented in `ENGINEERING_BLUEPRINT_V3_NETWORK_XRAY.md` (blueprint v3.1).

---

## 1. Purpose

Give the operator a concise, persistent view of autonomous testing: agent card slots (seeded from the Lumina sub-agent roster) each with their own live feed, surviving agent stop and restart; resumable stored command-sequence tasks; a bridge API so external runs (e.g. Lumina sub-agents) report into cards; and a full interactive CLI terminal inside the web app.

## 2. Settled decisions

| Decision | Choice | Rationale |
|---|---|---|
| Placement | Module inside `reflexion-recover` | Blueprint principle "same architecture, new domain"; reuses Hono routes, job runner, SSE broadcaster, manifest sidebar, vitest patterns |
| Executor behind cards | Stored parameterized command sequences | Deterministic, testable; resume re-dispatches the definition |
| Card feeds | Bridge API + app orchestrator | Cards populate from both app dispatches and external `POST /report` ingest |
| Terminal | Full PTY (node-pty) + ws, xterm.js client | "Working manual CLI terminal"; real shell with sudo |
| Access | Loopback + Tailscale (100.74.48.5) | Existing mesh; zero new infra |
| Live feed backbone | **Dragonfly** (Redis Streams + pub/sub), AOF enabled | 29 parallel sub-agents + many terminals: async multithreaded I/O, no main-thread serialization; Streams give auto-ID `seq` ordering and offset replay |
| Durable record | **SQLite (better-sqlite3)** for slots/tasks/runs/sessions + archived feed flush | Relational rows, low write rate, file-level durability; archive flush on run completion + periodic, so history survives total Dragonfly loss |
| Resume | New run with `resume_of` link; replay from Dragonfly Stream when alive, SQLite archive fallback | Cards persist after agent stop; resume continues |

## 3. File layout

```
src/agent-ops/
├── types.ts        # Slot, Task, Run, FeedEvent, TerminalSession, BridgeReport
├── store.ts        # SQLite schema + relational CRUD + archive flush + replay fallback
├── feedbus.ts      # Dragonfly client: XADD/XREAD streams, pub/sub fan-out, archive hooks
├── roster.ts       # slot seeding (coder/explore/plan/verify + operator) + CRUD
├── dispatcher.ts   # run dispatch / resume via stored-task executor (fake-able)
├── bridge.ts       # POST /report ingest + bearer-token auth + idempotent append
└── terminal.ts     # node-pty + ws session manager; PTY adapter injected for tests
ui/server/src/adapters/agent-ops.ts   # adapter matching existing adapter pattern
ui/server/src/routes/agent-ops.ts      # REST routes + WebSocket upgrade
ui/client/src/pages/AgentOpsPage.tsx    # card grid, feeds, resume, concise status view
ui/client/src/components/TerminalPanel.tsx  # @xterm/xterm front end
```

New dependencies: `node-pty`, `ws`, `redis` (Dragonfly RESP client), `@xterm/xterm`. All others already present.

## 4. Data model

### SQLite (`~/.reflexion-recover/agent-ops.db`, WAL, single writer, batched inserts)

```sql
CREATE TABLE slots (id TEXT PRIMARY KEY, name TEXT NOT NULL, role TEXT NOT NULL,
                    kind TEXT NOT NULL DEFAULT 'roster', created_at TEXT NOT NULL);
CREATE TABLE tasks (id TEXT PRIMARY KEY, slot_id TEXT NOT NULL REFERENCES slots(id),
                    name TEXT NOT NULL, definition JSON NOT NULL,
                    created_at TEXT NOT NULL, updated_at TEXT NOT NULL);
CREATE TABLE runs (id TEXT PRIMARY KEY, slot_id TEXT NOT NULL REFERENCES slots(id),
                   task_id TEXT REFERENCES tasks(id), kind TEXT NOT NULL CHECK(kind IN ('dispatch','bridge')),
                   status TEXT NOT NULL CHECK(status IN ('running','stopped','failed','completed')),
                   started_at TEXT NOT NULL, ended_at TEXT, resume_of TEXT REFERENCES runs(id));
CREATE TABLE events (id INTEGER PRIMARY KEY AUTOINCREMENT, run_id TEXT NOT NULL, seq INTEGER NOT NULL,
                     utc TEXT NOT NULL, source TEXT NOT NULL, stream TEXT NOT NULL,
                     line TEXT NOT NULL, meta JSON, UNIQUE(run_id, seq));
CREATE TABLE terminal_sessions (id TEXT PRIMARY KEY, created_at TEXT NOT NULL, last_active TEXT NOT NULL);
CREATE TABLE terminal_output (session_id TEXT NOT NULL, seq INTEGER NOT NULL, utc TEXT NOT NULL,
                             chunk TEXT NOT NULL, PRIMARY KEY(session_id, seq));
```

### Dragonfly (live layer)

- Stream per run: `feed:run:<run_id>`; entries carry `(seq, utc, source, stream, line, meta)`. `seq` is assigned by the server as a per-run monotonic counter at ingest time (dispatch and bridge alike); Dragonfly entry IDs are used only for stream-offset replay, never as `seq`.
- Pub/Sub channel `feed:slot:<slot_id>` for fan-out to SSE/WS subscribers.
- `AOF` enabled with `dir` under `~/.reflexion-recover/dragonfly/` so restarts preserve live feeds.
- **Archive flush:** on run completion and every N seconds (config, default 5), drained stream entries are written to SQLite `events`; the stream is trimmed afterwards (`XTRIM MAXLEN ~`) to bound memory.
- Replay order: live Stream first (`XREAD` from stored offset, ordered by entry ID, payload carries `seq`), SQLite `events` as fallback when the run has ended or Dragonfly is down; the two sources agree on `seq` because both store the server-assigned counter.

## 5. REST + WebSocket surface

- `GET /api/agent-ops/slots` — slots with latest run status + last feed line (concise card view)
- `POST /api/agent-ops/slots`, `POST /api/agent-ops/slots/:id/tasks`
- `POST /api/agent-ops/slots/:id/run` — dispatch stored task (body: `task_id`, `params`) → run id
- `POST /api/agent-ops/slots/:id/resume` — new run with `resume_of` = last run of slot
- `GET /api/agent-ops/slots/:id/feed?after=<seq>` — replay (live or archived)
- `POST /api/agent-ops/report` — bridge ingest; `Authorization: Bearer <token>`; body `{slot_id, run_label, source_agent, stream, lines[], meta}`; idempotent on `(run_id, seq)`; creates bridge run keyed by `run_label`
- `GET /api/agent-ops/tasks` / `DELETE .../tasks/:id`
- `WebSocket /ws/terminal?session=<id>` — node-pty login shell; client messages: input bytes, resize; server: output chunks, exit events, replay of persisted scrollback on connect from `terminal_output`

Manifest/sidebar: new "Agent Ops" group — Dashboard (AgentOpsPage) and Terminal.

## 6. Concurrency engineering

- Dragonfly client async (`redis` package); `XADD`s batched per agent per flush tick (default 200 ms or 50 lines).
- SSE/WS fan-out from Dragonfly pub/sub, not from per-connection polling.
- SQLite writes batched in a single-writer queue (better-sqlite3 is synchronous; WAL + transactions).
- One node-pty process per terminal session; no shared state between sessions.

## 7. Error handling

- Dragonfly unreachable at boot: app starts, feeds serve from SQLite archive only; a banner in the UI states degraded mode.
- Bridge token missing/wrong: 401, no partial write.
- Task step failure: run `status=failed`, stderr retained in feed; resume allowed.
- WS disconnect: PTY keeps running, output keeps persisting; reconnect replays from `terminal_output`.
- SQLite busy/lock: single-writer queue retries with backoff; never drops a row.

## 8. Testing

- vitest unit: store (schema, batched insert, archive flush, replay fallback), feedbus (fake RESP server or injected client), roster seeding, dispatcher (fake executor), bridge (auth, idempotency), routes via existing `app.test.ts` pattern.
- `terminal.ts` tested with an injected fake PTY adapter (no native binaries in CI).
- UI manual checklist: card render, live feed stream, resume, terminal type/echo/resize/reconnect replay.

## 9. Blueprint update

Append chapter "Module: Agent Ops Console (blueprint v3.1)" to `ENGINEERING_BLUEPRINT_V3_NETWORK_XRAY.md`: purpose, principles delta, file layout, deliverables A1–A8 (continuing the X10 series), build order, test plan; revision note in the document header.

## 10. Out of scope (tonight)

- Cloudflare Workers hosting, Tunnels, D1 (local + Tailscale only; Cloudflare integration deferred).
- LLM-dispatched card tasks (sequences only).
- Scheduled/cron monitoring, alerting, Malcolm/Timesketch import (blueprint future extensions).
- Multi-host sensors (Ark only).