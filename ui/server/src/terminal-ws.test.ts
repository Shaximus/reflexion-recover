import { afterEach, describe, expect, it } from "vitest";
import { createServer, type Server } from "node:http";
import type { AddressInfo } from "node:net";
import WebSocket from "ws";
import { attachTerminalWs, type TerminalManagerLike } from "./terminal-ws.js";
import { wsProtocols } from "../../client/src/api/token.js";

const TOKEN = "tok-0123456789"; // gitleaks:allow (synthetic test value)

interface Rig { server: Server; port: number; inputs: string[]; resizes: [number, number][]; opened: string[]; closeAll: () => void }

async function rig(): Promise<Rig> {
  const inputs: string[] = [];
  const resizes: [number, number][] = [];
  const opened: string[] = [];
  const termMgr: TerminalManagerLike = {
    open: (sessionId) => {
      opened.push(sessionId);
      let sink: { send(d: string): void } | null = null;
      return {
        attach: (s) => { sink = s; s.send("[hello]"); },
        input: (d) => { inputs.push(d); sink?.send(`echo:${d}`); },
        resize: (c, r) => { resizes.push([c, r]); },
        detachAll: () => { sink = null; },
      };
    },
  };
  const server = createServer((_req, res) => { res.statusCode = 404; res.end(); });
  await new Promise<void>((r) => server.listen(0, "127.0.0.1", () => r()));
  const port = (server.address() as AddressInfo).port;
  attachTerminalWs(server, { cfg: { host: "127.0.0.1", port, token: TOKEN }, termMgr });
  return { server, port, inputs, resizes, opened, closeAll: () => server.close() };
}

type Outcome = { kind: "open"; ws: WebSocket; protocol: string; frames: string[] } | { kind: "rejected"; status: number } | { kind: "closed" };

function connect(port: number, opts: { path?: string; protocols?: string[]; origin?: string | null; host?: string } = {}): Promise<Outcome> {
  return new Promise((resolve) => {
    const headers: Record<string, string> = {};
    if (opts.origin !== null) headers.Origin = opts.origin ?? `http://127.0.0.1:${port}`;
    if (opts.host !== undefined) headers.Host = opts.host;
    const ws = new WebSocket(`ws://127.0.0.1:${port}${opts.path ?? "/ws/terminal?session=s1"}`, opts.protocols, { headers });
    // Frames can arrive in the same tick as "open": collect them from the start.
    const frames: string[] = [];
    ws.on("message", (d) => frames.push(d.toString()));
    ws.on("open", () => resolve({ kind: "open", ws, protocol: ws.protocol, frames }));
    ws.on("unexpected-response", (_req, res) => resolve({ kind: "rejected", status: res.statusCode ?? 0 }));
    ws.on("error", () => resolve({ kind: "closed" }));
  });
}

let current: Rig | null = null;
afterEach(() => { current?.closeAll(); current = null; });

describe("terminal websocket guard", () => {
  it("refuses an upgrade with no token (401)", async () => {
    current = await rig();
    expect(await connect(current.port)).toEqual({ kind: "rejected", status: 401 });
    expect(current.opened).toEqual([]);
  });

  it("refuses a wrong token (401) and never opens a shell for it", async () => {
    current = await rig();
    expect(await connect(current.port, { protocols: wsProtocols("nope") })).toEqual({ kind: "rejected", status: 401 });
    expect(current.opened).toEqual([]);
  });

  it("refuses a token passed in the URL (it would end up in logs and history)", async () => {
    current = await rig();
    expect(await connect(current.port, { path: `/ws/terminal?session=s1&token=${TOKEN}` })).toEqual({ kind: "rejected", status: 401 });
  });

  it("refuses a valid token from a foreign Origin (cross-site websocket hijacking) with 403", async () => {
    current = await rig();
    const r = await connect(current.port, { protocols: wsProtocols(TOKEN), origin: "https://evil.example" });
    expect(r).toEqual({ kind: "rejected", status: 403 });
    expect(current.opened).toEqual([]);
  });

  it("refuses a valid token on a foreign Host (DNS rebinding) with 403", async () => {
    current = await rig();
    const r = await connect(current.port, { protocols: wsProtocols(TOKEN), host: "evil.example" });
    expect(r).toEqual({ kind: "rejected", status: 403 });
  });

  it("opens for the right token and origin, relays I/O, and does not echo the token back as the protocol", async () => {
    current = await rig();
    const r = await connect(current.port, { protocols: wsProtocols(TOKEN) });
    expect(r.kind).toBe("open");
    if (r.kind !== "open") return;
    expect(r.protocol).toBe("reflexion.v1");
    r.ws.send(JSON.stringify({ type: "input", data: "ls\n" }));
    r.ws.send(JSON.stringify({ type: "resize", cols: 100, rows: 30 }));
    await new Promise((res) => setTimeout(res, 150));
    r.ws.close();
    expect(current.opened).toEqual(["s1"]);
    expect(current.inputs).toEqual(["ls\n"]);
    expect(current.resizes).toEqual([[100, 30]]);
    expect(r.frames.map((f) => JSON.parse(f).data)).toEqual(expect.arrayContaining(["[hello]", "echo:ls\n"]));
  });

  it("lets a header-less client (no Origin) in when the token is right", async () => {
    current = await rig();
    const r = await connect(current.port, { protocols: wsProtocols(TOKEN), origin: null });
    expect(r.kind).toBe("open");
    if (r.kind === "open") r.ws.close();
  });

  it("does not leave other upgrade paths hanging", async () => {
    current = await rig();
    const r = await connect(current.port, { path: "/ws/other", protocols: wsProtocols(TOKEN) });
    expect(r.kind === "rejected" || r.kind === "closed").toBe(true);
  });
});
