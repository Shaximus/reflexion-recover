import { randomUUID } from "node:crypto";
import { createAdaptorServer } from "@hono/node-server";
import { WebSocketServer } from "ws";
import { createTerminalManager, nodePtyAdapter } from "../../../src/agent-ops/terminal.js";
import { isLoopback } from "./auth.js";
import { loadConfig } from "./config.js";
import { createApp } from "./app.js";
import { JobRegistry } from "./jobs/registry.js";
import { SseBroadcaster } from "./jobs/broadcaster.js";
import { JobService } from "./jobs/runner.js";
import { SecretVault } from "./secrets/vault.js";
import { seedRecoverRunner } from "./adapters/seed-recover.js";
import { crackRunner } from "./adapters/crack.js";
import { wipeRunner } from "./adapters/wipe.js";
import { passphraseCrackRunner } from "./adapters/passphrase-crack.js";
import { brainCrackRunner } from "./adapters/brain-crack.js";
import { keyForensicsRunner } from "./adapters/key-forensics.js";
import { artifactsRunner } from "./adapters/artifacts.js";
import { forensicsRunner } from "./adapters/forensics.js";
import { buildAgentOpsDeps } from "./adapters/agent-ops.js";
import { buildXrayRunner } from "./adapters/xray.js";

const cfg = loadConfig();
if (!isLoopback(cfg.host) && !cfg.token) {
  console.warn(`ui: bound to non-loopback host ${cfg.host} — exposed without auth, set UI_TOKEN`);
}
const registry = new JobRegistry(cfg.sessionDir);
registry.markInterruptedOnBoot();
const broadcaster = new SseBroadcaster();
const vault = new SecretVault();
const svc = new JobService(
  registry,
  broadcaster,
  cfg.sessionDir,
  (jobId, s) => vault.set(jobId, s.name, s.value),
  cfg.allowedRoots
);
svc.register(seedRecoverRunner);
svc.register(crackRunner);
svc.register(wipeRunner);
svc.register(passphraseCrackRunner);
svc.register(brainCrackRunner);
svc.register(keyForensicsRunner);
svc.register(artifactsRunner);
svc.register(forensicsRunner);
svc.register(buildXrayRunner(broadcaster));
const agentOps = await buildAgentOpsDeps(isLoopback(cfg.host) && !cfg.token, cfg.token ?? null);
const app = createApp(cfg, { jobsService: svc, broadcaster, vault, agentOps });

const termMgr = createTerminalManager({ store: agentOps.store, adapterFactory: (shell, cols, rows) => nodePtyAdapter.spawn(shell, cols, rows) });
const wss = new WebSocketServer({ noServer: true });
const server = createAdaptorServer({ fetch: app.fetch });
server.on("upgrade", (req, socket, head) => {
  const url = new URL(req.url ?? "/", `http://${req.headers.host ?? "localhost"}`);
  if (!url.pathname.startsWith("/ws/terminal")) return;
  wss.handleUpgrade(req, socket, head, (ws) => {
    const sessionId = url.searchParams.get("session") ?? randomUUID();
    let handle: ReturnType<typeof termMgr.open>;
    try {
      handle = termMgr.open(sessionId, 80, 24);
    } catch (err) {
      ws.send(JSON.stringify({ type: "error", message: err instanceof Error ? err.message : String(err) }));
      ws.close();
      return;
    }
    handle.attach({ send: (d) => { if (ws.readyState === 1) ws.send(JSON.stringify({ type: "output", data: d })); } });
    ws.on("message", (raw) => {
      try {
        const msg = JSON.parse(raw.toString()) as { type?: string; data?: string; cols?: number; rows?: number };
        if (msg.type === "input" && typeof msg.data === "string") handle.input(msg.data);
        else if (msg.type === "resize" && typeof msg.cols === "number" && typeof msg.rows === "number") handle.resize(msg.cols, msg.rows);
      } catch { /* malformed frame: ignore */ }
    });
    ws.on("close", () => handle.detachAll());
  });
});
server.listen(cfg.port, cfg.host, () => {
  console.log(`reflexion-recover UI server on http://${cfg.host}:${cfg.port} (session: ${cfg.sessionDir})`);
});
