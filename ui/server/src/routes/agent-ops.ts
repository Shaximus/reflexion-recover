import { Hono, type Context } from "hono";
import { z } from "zod";
import type { Store } from "../../../../src/agent-ops/store.js";
import type { FeedBus } from "../../../../src/agent-ops/feedbus.js";
import type { Executor } from "../../../../src/agent-ops/dispatcher.js";
import { dispatch, resume } from "../../../../src/agent-ops/dispatcher.js";
import { ingestReport } from "../../../../src/agent-ops/bridge.js";
import { runChannel } from "../../../../src/agent-ops/feedbus.js";
import { encodeSse } from "../jobs/broadcaster.js";
import { tokenMatches } from "../auth.js";

/** token: the UI token; bridgeToken: optional second token for bridge clients. There is no unauthenticated mode. */
export interface AgentOpsDeps { store: Store; bus: FeedBus; executor: Executor; token: string; bridgeToken?: string; }

const runSchema = z.object({
  task: z.object({ steps: z.array(z.object({ label: z.string(), cmd: z.string(), timeout_s: z.number().optional() })) }),
  taskId: z.string().optional(),
  params: z.record(z.string()).default({}),
});
const reportSchema = z.object({
  slot_id: z.string(), run_label: z.string(), source_agent: z.string(),
  stream: z.enum(["stdout", "stderr", "status"]),
  lines: z.array(z.string()),
  meta: z.record(z.unknown()).optional(),
  event_ids: z.array(z.string()).optional(),
});

export function agentOpsRoutes(deps: AgentOpsDeps): Hono {
  const app = new Hono();
  // Mutating endpoints require a token (header, or ?token= for EventSource-style clients). These
  // routes run caller-supplied shell commands, so there is deliberately no "loopback is fine" bypass.
  const accepted = [deps.token, deps.bridgeToken].filter((t): t is string => typeof t === "string" && t !== "");
  const requireToken = (c: Context): Response | null => {
    const m = /^Bearer (.+)$/.exec(c.req.header("authorization") ?? "");
    const given = m?.[1] ?? c.req.query("token") ?? "";
    if (given !== "" && accepted.some((t) => tokenMatches(t, given))) return null;
    return c.json({ error: { code: "unauthorized", message: "bad bridge token" } }, 401);
  };
  app.get("/api/agent-ops/slots", (c) => c.json({ slots: deps.store.listSlots(), busDegraded: deps.bus.degraded() }));
  app.post("/api/agent-ops/slots/:id/run", async (c) => {
    const un = requireToken(c);
    if (un !== null) return un;
    const body = await c.req.json().catch(() => null);
    const parsed = runSchema.safeParse(body);
    if (!parsed.success) return c.json({ error: { code: "bad-request", message: parsed.error.message } }, 400);
    try {
      const run = await dispatch(deps.store, deps.bus, { slotId: c.req.param("id"), task: parsed.data.task, taskId: parsed.data.taskId ?? null, kind: "dispatch", params: parsed.data.params, executor: deps.executor });
      return c.json({ run }, 202);
    } catch (err) {
      return c.json({ error: { code: "internal", message: err instanceof Error ? err.message : String(err) } }, 500);
    }
  });
  app.post("/api/agent-ops/slots/:id/resume", async (c) => {
    const un = requireToken(c);
    if (un !== null) return un;
    try {
      const run = await resume(deps.store, deps.bus, c.req.param("id"), deps.executor);
      return c.json({ run }, 202);
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      const notFound = msg.includes("nothing to resume") || msg.includes("no task");
      return c.json({ error: { code: notFound ? "not-found" : "internal", message: msg } }, notFound ? 404 : 500);
    }
  });
  app.get("/api/agent-ops/runs/:id/feed", async (c) => c.json({ events: await deps.bus.replay(c.req.param("id"), Number(c.req.query("after") ?? "0")) }));
  app.get("/api/agent-ops/slots/:id/summary", (c) => {
    const slotId = c.req.param("id");
    const slot = deps.store.listSlots().find((s) => s.id === slotId);
    if (slot === undefined) return c.json({ error: { code: "not-found", message: "unknown slot" } }, 404);
    const lastRun = deps.store.lastRunForSlot(slotId) ?? null;
    const lastEvents = lastRun === null ? [] : deps.store.replayEvents(lastRun.id, 0).slice(-5);
    return c.json({ slot, lastRun, lastEvents, degraded: deps.bus.degraded() });
  });
  app.get("/api/agent-ops/runs/:id/events", (c) => {
    const stream = new ReadableStream<Uint8Array>({
      start(controller) {
        const enc = new TextEncoder();
        let closed = false;
        let cancelled = false;
        const unsub = deps.bus.subscribe(runChannel(c.req.param("id")), (e) => {
          if (closed) return;
          controller.enqueue(enc.encode(encodeSse({ event: "feed", data: e })));
        });
        unsub.then((un) => { if (cancelled) un(); });
        c.req.raw.signal.addEventListener("abort", () => {
          cancelled = true;
          unsub.then((un) => un());
          if (!closed) { closed = true; controller.close(); }
        });
      },
    });
    return new Response(stream, { headers: { "Content-Type": "text/event-stream", "Cache-Control": "no-store", Connection: "keep-alive" } });
  });
  app.post("/api/agent-ops/report", async (c) => {
    const un = requireToken(c);
    if (un !== null) return un;
    const body = await c.req.json().catch(() => null);
    const parsed = reportSchema.safeParse(body);
    if (!parsed.success) return c.json({ error: { code: "bad-request", message: parsed.error.message } }, 400);
    return c.json(await ingestReport(deps.store, deps.bus, parsed.data), 202);
  });
  return app;
}