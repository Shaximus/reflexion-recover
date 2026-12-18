import { existsSync, readFileSync } from "node:fs";
import { join } from "node:path";
import { Hono } from "hono";
import { serveStatic } from "@hono/node-server/serve-static";
import { authMiddleware } from "./auth.js";
import { healthRoutes } from "./routes/health.js";
import { fsRoutes } from "./routes/fs.js";
import { jobsRoutes } from "./routes/jobs.js";
import { secretsRoutes } from "./routes/secrets.js";
import { intakeRoutes } from "./routes/intake.js";
import { syncRoutes } from "./routes/sync.js";
import { agentOpsRoutes, type AgentOpsDeps } from "./routes/agent-ops.js";
import { xrayRoutes } from "./routes/xray.js";
import type { JobService } from "./jobs/runner.js";
import type { SseBroadcaster } from "./jobs/broadcaster.js";
import type { SecretVault } from "./secrets/vault.js";
import type { UiConfig } from "./types.js";

export interface AppDeps {
  jobsService: JobService;
  broadcaster: SseBroadcaster;
  vault: SecretVault;
  agentOps?: AgentOpsDeps;
}

export function createApp(cfg: UiConfig, deps: AppDeps, startedAtMs: number = Date.now()): Hono {
  const app = new Hono();
  // Non-loopback + token configured → gate only /api/* (except /api/health);
  // the static SPA shell stays loadable so TokenGate can render and prompt
  // for the token (see auth.ts). null (loopback or no token) mounts nothing,
  // keeping that path byte-identical.
  const auth = authMiddleware(cfg);
  if (auth !== null) app.use("*", auth);
  app.route("/", healthRoutes(cfg, deps.jobsService, startedAtMs));
  app.route("/", jobsRoutes(deps.jobsService, deps.broadcaster, cfg));
  app.route("/", secretsRoutes(deps.jobsService, deps.vault));
  app.route("/", fsRoutes(cfg));
  app.route("/", intakeRoutes(cfg));
  app.route("/", syncRoutes(cfg, { vault: deps.vault }));
  if (deps.agentOps !== undefined) app.route("/", agentOpsRoutes(deps.agentOps));
  app.route("/", xrayRoutes(deps.jobsService));

  // Static client (production): serve the built SPA when present; index.html
  // fallback for non-/api GETs (SPA deep links).
  const clientIndex = join(cfg.clientDir, "index.html");
  if (existsSync(clientIndex)) {
    const CSP = "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'";
    app.use("*", async (c, next) => {
      c.header("Content-Security-Policy", CSP);
      await next();
    });
    app.use("*", serveStatic({ root: cfg.clientDir }));
    app.get("*", (c) => {
      if (c.req.path.startsWith("/api/")) {
        return c.json({ error: { code: "not-found", message: "unknown endpoint" } }, 404);
      }
      // The bundle existed at startup but may have been shredded since (a
      // wipe of a dir containing the repo): answer with JSON, not a raw throw.
      if (!existsSync(clientIndex)) {
        return c.json({ error: { code: "client-missing", message: `client bundle missing at ${cfg.clientDir}` } }, 500);
      }
      return c.html(readFileSync(clientIndex, "utf8"));
    });
  } else if (process.env.UI_WARN_NO_CLIENT !== "0") {
    console.warn(`ui: client bundle not found at ${cfg.clientDir} — serving API only (run npm run ui:build)`);
  }
  return app;
}
