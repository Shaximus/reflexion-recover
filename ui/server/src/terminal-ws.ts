import { randomUUID } from "node:crypto";
import type { IncomingHttpHeaders, Server } from "node:http";
import type { Duplex } from "node:stream";
import { WebSocketServer } from "ws";
import { tokenMatches } from "./auth.js";
import { checkBrowserOrigin, checkHost, logDenied } from "./guard.js";
import type { UiConfig } from "./types.js";

/** Subprotocol the client selects; the token rides in a second one and is never echoed back. */
export const WS_PROTOCOL = "reflexion.v1";
export const WS_TOKEN_PREFIX = "reflexion.token.";

/** The client base64url-encodes the token (a subprotocol must be an RFC 7230 token). Invalid input decodes to "". */
export function decodeWsToken(encoded: string): string {
  if (!/^[A-Za-z0-9_-]*$/.test(encoded)) return "";
  try {
    return Buffer.from(encoded, "base64url").toString("utf8");
  } catch {
    return "";
  }
}

export interface TerminalHandleLike {
  attach(sink: { send(data: string): void }): void;
  input(data: string): void;
  resize(cols: number, rows: number): void;
  detachAll(): void;
}
export interface TerminalManagerLike {
  open(sessionId: string, cols: number, rows: number): TerminalHandleLike;
}

export type TerminalWsCfg = Pick<UiConfig, "host" | "port" | "token" | "allowedHosts">;
export type UpgradeVerdict = { ok: true } | { ok: false; status: 401 | 403; code: string };

/**
 * Everything a websocket upgrade must prove before a shell is opened: a Host we answer to (DNS
 * rebinding), a same-origin Origin (cross-site websocket hijacking: browsers do not apply the
 * same-origin policy to websockets, so this check is the only thing stopping any web page from
 * connecting), and the token. The token comes from Sec-WebSocket-Protocol (base64url, see
 * decodeWsToken), not the URL, so it never lands in a log or browser history.
 */
export function checkUpgrade(headers: IncomingHttpHeaders, cfg: TerminalWsCfg): UpgradeVerdict {
  const host = headers.host;
  const h = checkHost(host, cfg);
  if (!h.ok) return { ok: false, status: 403, code: h.code };
  const site = headers["sec-fetch-site"];
  const o = checkBrowserOrigin({ origin: headers.origin, "sec-fetch-site": Array.isArray(site) ? site[0] : site, host }, cfg);
  if (!o.ok) return { ok: false, status: 403, code: o.code };
  if (cfg.token === null) return { ok: true }; // auth explicitly disabled (tests, embedding)
  if (typeof cfg.token !== "string" || cfg.token === "") return { ok: false, status: 401, code: "unauthorized" }; // fail closed
  const offered = String(headers["sec-websocket-protocol"] ?? "").split(",").map((p) => p.trim()).filter((p) => p !== "");
  const given = decodeWsToken(offered.find((p) => p.startsWith(WS_TOKEN_PREFIX))?.slice(WS_TOKEN_PREFIX.length) ?? "");
  if (given === "" || !tokenMatches(cfg.token, given)) return { ok: false, status: 401, code: "unauthorized" };
  return { ok: true };
}

const STATUS_TEXT = { 401: "Unauthorized", 403: "Forbidden", 404: "Not Found" } as const;

function reject(socket: Duplex, status: 401 | 403 | 404): void {
  socket.write(`HTTP/1.1 ${status} ${STATUS_TEXT[status]}\r\nConnection: close\r\nContent-Length: 0\r\n\r\n`);
  socket.destroy();
}

/** Mount the guarded /ws/terminal endpoint on an http server. Every other upgrade is refused. */
export function attachTerminalWs(server: Server, deps: { cfg: TerminalWsCfg; termMgr: TerminalManagerLike }): void {
  const wss = new WebSocketServer({ noServer: true, handleProtocols: (protocols) => (protocols.has(WS_PROTOCOL) ? WS_PROTOCOL : false) });
  server.on("upgrade", (req, socket, head) => {
    const url = new URL(req.url ?? "/", "http://localhost");
    if (!url.pathname.startsWith("/ws/terminal")) {
      reject(socket, 404);
      return;
    }
    const verdict = checkUpgrade(req.headers, deps.cfg);
    if (!verdict.ok) {
      logDenied(verdict.code, "UPGRADE", url.pathname);
      reject(socket, verdict.status);
      return;
    }
    wss.handleUpgrade(req, socket, head, (ws) => {
      const raw = url.searchParams.get("session");
      const sessionId = raw !== null && /^[A-Za-z0-9_-]{1,64}$/.test(raw) ? raw : randomUUID();
      let handle: TerminalHandleLike;
      try {
        handle = deps.termMgr.open(sessionId, 80, 24);
      } catch (err) {
        ws.send(JSON.stringify({ type: "error", message: err instanceof Error ? err.message : String(err) }));
        ws.close();
        return;
      }
      handle.attach({ send: (d) => { if (ws.readyState === 1) ws.send(JSON.stringify({ type: "output", data: d })); } });
      ws.on("message", (frame) => {
        try {
          const msg = JSON.parse(frame.toString()) as { type?: string; data?: string; cols?: number; rows?: number };
          if (msg.type === "input" && typeof msg.data === "string") handle.input(msg.data);
          else if (msg.type === "resize" && typeof msg.cols === "number" && typeof msg.rows === "number") handle.resize(msg.cols, msg.rows);
        } catch { /* malformed frame: ignore */ }
      });
      ws.on("close", () => handle.detachAll());
    });
  });
}
