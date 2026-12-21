import type { Server } from "node:http";
import { createAdaptorServer } from "@hono/node-server";
import { createTerminalManager, nodePtyAdapter } from "../../../src/agent-ops/terminal.js";
import { isLoopback } from "./auth.js";
import { attachTerminalWs } from "./terminal-ws.js";
import { writeTokenFile } from "./token-file.js";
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
const token = cfg.token;
if (typeof token !== "string" || token === "") throw new Error("auth cannot be disabled in the server entry");
if (!isLoopback(cfg.host)) {
  console.warn(`ui: bound to non-loopback host ${cfg.host} — every request needs the token; set UI_ALLOWED_HOSTS to the names clients use`);
}
const where = cfg.tokenGenerated === true ? writeTokenFile(token) : null;
if (where !== null) console.log(`ui: per-boot token written to ${where} (owner-only)`);
else console.log("ui: using the token from UI_TOKEN");
if (cfg.injectToken === true) {
  console.warn("ui: UI_INJECT_TOKEN=1: the page embeds the token, so any local process can read it from GET /; use only on a single-user machine");
} else {
  // Never print the token itself (logs, scrollback). The fragment is not sent to the server.
  const src = where !== null ? `$(cat ${where})` : "$UI_TOKEN";
  console.log(`ui: open the UI with the token in the URL fragment:  printf '%s\\n' "http://127.0.0.1:${cfg.port}/#token=${src}"`);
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
const agentOps = await buildAgentOpsDeps(token, cfg.bridgeToken);
const app = createApp(cfg, { jobsService: svc, broadcaster, vault, agentOps });

const termMgr = createTerminalManager({ store: agentOps.store, adapterFactory: (shell, cols, rows) => nodePtyAdapter.spawn(shell, cols, rows) });
const server = createAdaptorServer({ fetch: app.fetch });
attachTerminalWs(server as Server, { cfg, termMgr });
server.listen(cfg.port, cfg.host, () => {
  console.log(`reflexion-recover UI server on http://${cfg.host}:${cfg.port} (session: ${cfg.sessionDir})`);
});
