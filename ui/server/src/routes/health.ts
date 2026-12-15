import { Hono } from "hono";
import { CAPABILITY_MANIFEST } from "../manifest.js";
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
  // Manifest-driven: sync entries are always served; job entries appear only
  // when a runner is registered under that id (M1 dynamic filtering kept).
  app.get("/api/commands", (c) => {
    const registered = svc.capabilities();
    const commands = CAPABILITY_MANIFEST.filter(
      (e) => e.mode === "sync" || registered.includes(e.id)
    );
    return c.json({ commands });
  });
  return app;
}
