import { serve } from "@hono/node-server";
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
const app = createApp(cfg, { jobsService: svc, broadcaster, vault, agentOps: buildAgentOpsDeps() });

serve({ fetch: app.fetch, port: cfg.port, hostname: cfg.host }, (info) => {
  console.log(`reflexion-recover UI server on http://${info.address}:${info.port} (session: ${cfg.sessionDir})`);
});
