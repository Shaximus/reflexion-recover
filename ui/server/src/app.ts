import { Hono } from "hono";
import { healthRoutes } from "./routes/health.js";
import { fsRoutes } from "./routes/fs.js";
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
  app.route("/", fsRoutes(cfg));
  return app;
}
