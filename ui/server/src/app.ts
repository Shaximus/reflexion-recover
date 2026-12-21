import { existsSync, readFileSync } from "node:fs";
import { join } from "node:path";
import { Hono, type Context, type MiddlewareHandler } from "hono";
import { serveStatic } from "@hono/node-server/serve-static";
import { authMiddleware, isLoopback } from "./auth.js";
import { checkBrowserOrigin, checkHost, isLoopbackHostHeader, logDenied } from "./guard.js";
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

const MUTATING = new Set(["POST", "PUT", "PATCH", "DELETE"]);

/**
 * First line of defence against web pages driving the console (DNS rebinding, CSRF):
 * the Host must be one we answer to, and a browser's mutating request must be same-origin.
 */
function webGuard(cfg: UiConfig): MiddlewareHandler {
  return async (c, next) => {
    const host = c.req.header("host") ?? new URL(c.req.url).host;
    const h = checkHost(host, cfg);
    if (!h.ok) {
      logDenied(h.code, c.req.method, c.req.path);
      return c.json({ error: { code: h.code, message: h.message } }, h.status);
    }
    if (MUTATING.has(c.req.method)) {
      const o = checkBrowserOrigin({ origin: c.req.header("origin"), "sec-fetch-site": c.req.header("sec-fetch-site"), host }, cfg);
      if (!o.ok) {
        logDenied(o.code, c.req.method, c.req.path);
        return c.json({ error: { code: o.code, message: o.message } }, o.status);
      }
    }
    await next();
  };
}

/**
 * A mutating /api request that carries a body must declare it as JSON. text/plain, form and
 * type-less bodies are the "simple requests" a foreign page can send without a CORS preflight.
 * Body presence is read from the wire headers (Content-Length / Transfer-Encoding), so a
 * body-less POST (the UI's resume button) is unaffected.
 */
function jsonBodyGuard(): MiddlewareHandler {
  return async (c, next) => {
    if (MUTATING.has(c.req.method)) {
      const len = c.req.header("content-length");
      const hasBody = (len !== undefined && len !== "0") || c.req.header("transfer-encoding") !== undefined;
      const type = (c.req.header("content-type") ?? "").toLowerCase();
      if (hasBody && !/^application\/json(\s*;|$)/.test(type)) {
        logDenied("unsupported-media-type", c.req.method, c.req.path);
        return c.json({ error: { code: "unsupported-media-type", message: "request bodies must be application/json" } }, 415);
      }
    }
    await next();
  };
}

/** What the shell's embedding rules need to know about the request. */
interface IndexRequest { host: string; fetchDest: string | undefined; fetchSite: string | undefined }

/**
 * The SPA shell, with the per-boot token embedded only when the operator opted in (UiConfig.injectToken).
 * This response is unauthenticated, so even then the token goes only to: a loopback bind; a request that
 * arrived under a built-in loopback Host (never an allow-listed reverse-proxy name); and a browser page
 * navigation (Sec-Fetch-Dest: document from this site), not curl, a script, or a sub-resource load. That last
 * check is hygiene, not a boundary: a hostile local process can forge the headers, which is why this is opt-in.
 */
function renderIndex(cfg: UiConfig, html: string, req: IndexRequest): { html: string; token: boolean } {
  const navigation = req.fetchDest === "document" && (req.fetchSite === "none" || req.fetchSite === "same-origin");
  if (
    cfg.injectToken !== true || typeof cfg.token !== "string" || cfg.token === "" ||
    !isLoopback(cfg.host) || !isLoopbackHostHeader(req.host, cfg.port) || !navigation
  ) {
    return { html, token: false };
  }
  const meta = `<meta name="reflexion-ui-token" content="${cfg.token}">`;
  return { html: /<head[^>]*>/i.test(html) ? html.replace(/<head[^>]*>/i, (m) => `${m}${meta}`) : `${meta}${html}`, token: true };
}

export function createApp(cfg: UiConfig, deps: AppDeps, startedAtMs: number = Date.now()): Hono {
  const app = new Hono();
  // Order matters: Host/Origin guard -> token auth -> JSON-body check -> routes.
  // Auth gates /api/* (except /api/health) on every bind; the static SPA shell stays
  // loadable so TokenGate can render (see auth.ts).
  app.use("*", webGuard(cfg));
  const auth = authMiddleware(cfg);
  if (auth !== null) app.use("*", auth);
  app.use("/api/*", jsonBodyGuard());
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
    const sendIndex = (c: Context) => {
      if (!existsSync(clientIndex)) {
        return c.json({ error: { code: "client-missing", message: `client bundle missing at ${cfg.clientDir}` } }, 500);
      }
      const out = renderIndex(cfg, readFileSync(clientIndex, "utf8"), {
        host: c.req.header("host") ?? new URL(c.req.url).host,
        fetchDest: c.req.header("sec-fetch-dest"),
        fetchSite: c.req.header("sec-fetch-site"),
      });
      if (out.token) c.header("Cache-Control", "no-store");
      return c.html(out.html);
    };
    // The shell is served through renderIndex, not serveStatic, so the token can ride along.
    app.get("/", sendIndex);
    app.get("/index.html", sendIndex);
    app.use("*", serveStatic({ root: cfg.clientDir }));
    app.get("*", (c) => {
      if (c.req.path.startsWith("/api/")) {
        return c.json({ error: { code: "not-found", message: "unknown endpoint" } }, 404);
      }
      // The bundle existed at startup but may have been shredded since (a
      // wipe of a dir containing the repo): sendIndex answers with JSON, not a raw throw.
      return sendIndex(c);
    });
  } else if (process.env.UI_WARN_NO_CLIENT !== "0") {
    console.warn(`ui: client bundle not found at ${cfg.clientDir} — serving API only (run npm run ui:build)`);
  }
  return app;
}
