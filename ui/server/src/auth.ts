import { timingSafeEqual } from "node:crypto";
import type { MiddlewareHandler } from "hono";
import type { UiConfig } from "./types.js";

/** Hosts treated as loopback — never gated, even when a token is configured. */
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
 * Token auth for non-loopback exposure (M4 T2). Active only when cfg.host is
 * NON-loopback AND cfg.token is set; returns null (→ no middleware mounted,
 * byte-identical loopback behavior) otherwise. Gates ONLY /api/* (except
 * /api/health): `Authorization: Bearer <token>` or `?token=<token>` must
 * match (constant-time); anything else → 401 {error:{code:"unauthorized"}}.
 * The ?token= form exists because EventSource (SSE) cannot set request
 * headers.
 *
 * The static SPA shell ("/" and "/assets/*") stays ungated on purpose: the
 * bundle is not secret, and gating it would 401 the very client that renders
 * TokenGate, leaving operators with raw JSON at "/" and a blank page after
 * ?token= (the HTML would load but its /assets/* script requests would 401).
 * Ungated static makes TokenGate the coherent entry path: the UI loads and
 * prompts for the token when API calls 401.
 */
export function authMiddleware(cfg: UiConfig): MiddlewareHandler | null {
  if (isLoopback(cfg.host) || !cfg.token) return null;
  const expected = cfg.token;
  return async (c, next) => {
    const path = c.req.path;
    if (path.startsWith("/api/") && path !== "/api/health") {
      const provided: string | null = bearerToken(c.req.header("authorization")) ?? c.req.query("token") ?? null;
      if (provided === null || !tokenMatches(expected, provided)) {
        return c.json({ error: { code: "unauthorized", message: "missing or invalid token" } }, 401);
      }
    }
    await next();
  };
}
