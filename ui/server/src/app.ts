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