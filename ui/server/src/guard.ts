import { randomBytes } from "node:crypto";
import { isLoopback } from "./auth.js";
import type { UiConfig } from "./types.js";

/** Request checks that stop a *web page* (not a person at a terminal) from driving the console. */
export type GuardCfg = Pick<UiConfig, "host" | "port"> & { allowedHosts?: string[] };

export type Verdict =
  | { ok: true }
  | { ok: false; status: 403; code: "forbidden-host" | "forbidden-origin"; message: string };

const OK: Verdict = { ok: true };
const LOOPBACK_NAMES = ["127.0.0.1", "localhost", "[::1]"];

/** 256 random bits, hex: the per-boot token. */
export function generateToken(): string {
  return randomBytes(32).toString("hex");
}

function loopbackHostHeaders(port: number): Set<string> {
  const out = new Set<string>();
  for (const n of LOOPBACK_NAMES) {
    out.add(n);
    out.add(`${n}:${port}`);
  }
  return out;
}

/** Host header values the server answers to (lower-case, with and without the port). */
export function allowedHostHeaders(cfg: GuardCfg): Set<string> {
  const out = loopbackHostHeaders(cfg.port);
  for (const h of cfg.allowedHosts ?? []) out.add(h.toLowerCase());
  return out;
}

/**
 * True only for the built-in loopback names. `allowedHosts` widens what the server ANSWERS to (a reverse proxy
 * on this machine reaches a loopback bind under its public name), but a request arriving under such a name may
 * come from anywhere, so it must never be handed the token.
 */
export function isLoopbackHostHeader(header: string | undefined, port: number): boolean {
  const h = (header ?? "").trim().toLowerCase();
  return h !== "" && loopbackHostHeaders(port).has(h);
}

/**
 * Defence against DNS rebinding: a page on evil.example that re-points its name at 127.0.0.1 still
 * sends `Host: evil.example`. Enforced on loopback binds and whenever an allow-list is configured;
 * on a wide bind with no list the token is the gate and the Host is not guessed.
 */
export function checkHost(header: string | undefined, cfg: GuardCfg): Verdict {
  const enforce = isLoopback(cfg.host) || (cfg.allowedHosts?.length ?? 0) > 0;
  if (!enforce) return OK;
  const h = (header ?? "").trim().toLowerCase();
  if (h !== "" && allowedHostHeaders(cfg).has(h)) return OK;
  return { ok: false, status: 403, code: "forbidden-host", message: "request Host is not an allowed address for this server" };
}

/**
 * Defence against CSRF and cross-site websocket hijacking: browsers always attach Origin to a
 * cross-origin POST or websocket upgrade (and modern ones Sec-Fetch-Site), and page script cannot
 * forge either. Clients that send neither (curl, agents) are not browsers and are gated by the token.
 */
export function checkBrowserOrigin(h: { origin?: string | undefined; "sec-fetch-site"?: string | undefined; host?: string | undefined }, cfg: GuardCfg): Verdict {
  const fail: Verdict = { ok: false, status: 403, code: "forbidden-origin", message: "cross-origin request refused" };
  const site = h["sec-fetch-site"];
  if (site !== undefined && site !== "same-origin" && site !== "none") return fail;
  const origin = h.origin;
  if (origin === undefined) return OK;
  const allowed = new Set<string>();
  for (const host of allowedHostHeaders(cfg)) allowed.add(`http://${host}`).add(`https://${host}`);
  // On a wide bind the page may legitimately be loaded from whatever address reached us; the Origin
  // must then match that very Host (same-origin), which a foreign page cannot arrange.
  if (h.host !== undefined && h.host.trim() !== "" && checkHost(h.host, cfg).ok) {
    const host = h.host.trim().toLowerCase();
    allowed.add(`http://${host}`).add(`https://${host}`);
  }
  return allowed.has(origin.toLowerCase()) ? OK : fail;
}

/** Path without its query string, safe to log (the query can carry ?token=). */
export function redactPath(url: string): string {
  return url.split("?")[0]?.split("#")[0] ?? "";
}

/** One line per refused request; never the query string or any header value. */
export function logDenied(reason: string, method: string, url: string): void {
  console.warn(`ui: denied ${reason} ${method} ${redactPath(url)}`);
}
