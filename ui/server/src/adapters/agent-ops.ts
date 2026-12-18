import { mkdirSync } from "node:fs";
import { homedir } from "node:os";
import { join } from "node:path";
import { openStore } from "../../../../src/agent-ops/store.js";
import { createFeedBus } from "../../../../src/agent-ops/feedbus.js";
import { seedRoster } from "../../../../src/agent-ops/roster.js";
import type { AgentOpsDeps } from "../routes/agent-ops.js";
import type { Executor } from "../../../../src/agent-ops/dispatcher.js";

const shellExec: Executor = {
  runStep: (cmd, timeoutS) => new Promise((resolve) => {
    import("node:child_process").then(({ spawn }) => {
      const child = spawn("bash", ["-c", cmd], { timeout: timeoutS * 1000 });
      let out = "";
      let err = "";
      child.stdout.on("data", (d) => { out += d.toString(); });
      child.stderr.on("data", (d) => { err += d.toString(); });
      child.on("close", (code) => resolve({ code: code ?? 0, out, err }));
      child.on("error", (e) => resolve({ code: 127, out, err: err + String(e) }));
    });
  }),
};

export function buildAgentOpsDeps(): AgentOpsDeps {
  mkdirSync(join(homedir(), ".reflexion-recover"), { recursive: true });
  const store = openStore(join(homedir(), ".reflexion-recover", "agent-ops.db"));
  seedRoster(store);
  // Dragonfly client wired in T10 verification; degraded archive-only until then.
  const bus = createFeedBus({ store, client: null });
  return { store, bus, executor: shellExec, token: process.env.AGENT_OPS_TOKEN ?? "dev-token" };
}