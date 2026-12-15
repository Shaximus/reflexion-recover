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
        let closed = false;
        // subscribe() replays history synchronously, so a replayed "done" frame
        // can fire this callback before subscribe() returns — hence `off` is
        // declared outside the call and used defensively.
        let off: (() => void) | undefined;
        off = broadcaster.subscribe(id, (e: SseEvent) => {
          controller.enqueue(enc.encode(encodeSse(e)));
          if (e.event === "done" || e.event === "closed") {
            off?.();
            if (closed) return;
            closed = true;
            controller.close();
          }
        });
        c.req.raw.signal.addEventListener("abort", () => { off?.(); if (closed) return; closed = true; controller.close(); });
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
