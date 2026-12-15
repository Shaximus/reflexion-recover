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