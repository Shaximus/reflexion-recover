import { serve } from "@hono/node-server";
import { loadConfig } from "./config.js";
import { createApp } from "./app.js";

const cfg = loadConfig();
const app = createApp(cfg, { jobs: undefined as never, vault: undefined as never, runners: undefined as never });

serve({ fetch: app.fetch, port: cfg.port, hostname: cfg.host }, (info) => {
  console.log(`reflexion-recover UI server on http://${info.address}:${info.port} (session: ${cfg.sessionDir})`);
});