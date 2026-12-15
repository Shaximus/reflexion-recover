import { Hono } from "hono";
import type { JobService } from "../jobs/runner.js";
import type { UiConfig } from "../types.js";

export function healthRoutes(cfg: UiConfig, svc: JobService, startedAtMs: number): Hono {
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
      commands: svc.capabilities().map((id) => ({ id, label: id, mode: "job" as const })),
    })
  );
  return app;
}
