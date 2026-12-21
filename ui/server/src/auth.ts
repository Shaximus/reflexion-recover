import { timingSafeEqual } from "node:crypto";
import type { MiddlewareHandler } from "hono";
import { logDenied } from "./guard.js";
import type { UiConfig } from "./types.js";

/** Hosts that bind only to this machine. (Loopback is NOT trusted for auth: a web page in your browser reaches it too.) */
const LOOPBACK_HOSTS = new Set(["127.0.0.1", "localhost", "::1"]);

export function isLoopback(host: string): boolean {
  return LOOPBACK_HOSTS.has(host);
}

/** Constant-time comparison with a length guard (timingSafeEqual throws on mismatched lengths). */
export function tokenMatches(expected: string, provided: string): boolean {
  const a = Buffer.from(expected, "utf8");
  const b = Buffer.from(provided, "utf8");
  if (a.length !== b.length) return false;
  return timingSafeEqual(a, b);
}

function bearerToken(header: string | undefined): string | null {
  const m = header !== undefined ? /^Bearer (.+)$/.exec(header) : null;
  return m !== null ? (m[1] ?? null) : null;
}

/**
 * Token auth, always on. Every /api/* route except /api/health needs
 * `Authorization: Bearer <token>` or `?token=<token>` (constant-time compare);
 * anything else -> 401 {error:{code:"unauthorized"}}. There is no loopback or
 * tokenless exemption: a loopback bind is reachable by any web page the
 * operator's browser loads, so "local" is not an identity. The ?token= form
 * exists because EventSource (SSE) cannot set request headers.
 *
 * The one switch-off is `cfg.token === null`, which only code can set
 * (tests, embedding); the server entry refuses it. A config with no token at
 * all is a programming error and throws instead of silently serving open.
 *
 * `cfg.bridgeToken` (env AGENT_OPS_TOKEN) is additionally accepted on
 * /api/agent-ops/* so bridge clients need not hold the UI token.
 *
 * The static SPA shell ("/" and "/assets/*") stays ungated on purpose: the
 * bundle is not secret and TokenGate needs it to render. On a loopback bind
 * the server hands the shell the token itself (see app.ts).
 */
export function authMiddleware(cfg: UiConfig): MiddlewareHandler | null {
  if (cfg.token === null) return null;
  if (cfg.token === undefined || cfg.token === "") {
    throw new Error("UiConfig.token must be set (loadConfig does this); pass token: null to disable auth explicitly");
  }
  const expected = cfg.token;
  const bridge = cfg.bridgeToken !== undefined && cfg.bridgeToken !== "" ? cfg.bridgeToken : null;
  return async (c, next) => {
    const path = c.req.path;
    if (path.startsWith("/api/") && path !== "/api/health") {
      const provided: string | null = bearerToken(c.req.header("authorization")) ?? c.req.query("token") ?? null;
      const ok =
        provided !== null &&
        (tokenMatches(expected, provided) || (bridge !== null && path.startsWith("/api/agent-ops/") && tokenMatches(bridge, provided)));
      if (!ok) {
        logDenied("unauthorized", c.req.method, path);
        return c.json({ error: { code: "unauthorized", message: "missing or invalid token" } }, 401);
      }
    }
    await next();
  };
}
