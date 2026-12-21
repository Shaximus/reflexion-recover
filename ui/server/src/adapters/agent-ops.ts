import { mkdirSync } from "node:fs";
import { homedir } from "node:os";
import { join } from "node:path";
import { openStore } from "../../../../src/agent-ops/store.js";
import { createFeedBus, type RedisLike } from "../../../../src/agent-ops/feedbus.js";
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

export async function buildAgentOpsDeps(token: string, bridgeToken?: string): Promise<AgentOpsDeps> {
  if (token === "") throw new Error("agent-ops needs a non-empty token; there is no unauthenticated mode");
  mkdirSync(join(homedir(), ".reflexion-recover"), { recursive: true });
  const store = openStore(join(homedir(), ".reflexion-recover", "agent-ops.db"));
  seedRoster(store);
  const bus = createFeedBus({ store, client: await tryDragonfly() });
  return { store, bus, executor: shellExec, token, ...(bridgeToken !== undefined ? { bridgeToken } : {}) };
}

interface AnyRedisClient {
  connect(): Promise<unknown>;
  ping(): Promise<unknown>;
  quit(): Promise<unknown>;
  on(ev: string, cb: (...a: unknown[]) => void): unknown;
  xAdd(key: string, id: string, fields: Record<string, string>): Promise<unknown>;
  xRead(keys: Record<string, string>): Promise<unknown>;
  xTrim(key: string, strategy: "MAXLEN" | "MINID", threshold: number): Promise<unknown>;
  publish(channel: string, message: string): Promise<unknown>;
  pSubscribe(pattern: string, cb: (ch: string, msg: string) => void): Promise<unknown>;
}

// Wraps a node-redis client into the feedbus RedisLike shape.
// xRead returns [{ name, messages: [{ id, message }] }] which we remap to
// { [stream]: [id, fields] } with the encoded payload under fields.payload.
function wrapRedis(c: AnyRedisClient): RedisLike {
  return {
    xAdd: (key, id, fields) => c.xAdd(key, id, fields) as Promise<unknown>,
    xRead: async (keys) => {
      const key = Object.keys(keys)[0] ?? "";
      const id = keys[key] ?? "0";
      const raw = (await c.xRead({ key, id } as never)) as { name?: string; messages?: { id: string; message: Record<string, string> }[] }[] | null;
      const out: Record<string, [string, Record<string, string>][]> = {};
      if (Array.isArray(raw)) {
        for (const r of raw) {
          const name = r.name ?? key;
          out[name] = (r.messages ?? []).map((m) => [m.id, { payload: JSON.stringify(m.message) }]);
        }
      }
      return out;
    },
    xTrim: (key, opts) => c.xTrim(key, "MAXLEN", opts.MAXLEN ?? 1000) as Promise<unknown>,
    publish: (channel, message) => c.publish(channel, message) as Promise<unknown>,
    // node-redis v5 delivers (message, channel); feedbus expects (channel, message).
    pSubscribe: (pattern, cb) => c.pSubscribe(pattern, (msg, ch) => cb(ch, msg)) as Promise<unknown>,
    quit: () => c.quit() as Promise<unknown>,
  };
}

async function tryDragonfly(): Promise<RedisLike | null> {
  const url = process.env.DRAGONFLY_URL ?? "redis://127.0.0.1:6380";
  try {
    const { createClient } = await import("redis");
    const client = createClient({ url }) as unknown as AnyRedisClient;
    client.on("error", () => { /* feedbus stays live-or-degraded; errors are non-fatal */ });
    await Promise.race([
      client.connect(),
      new Promise((_, reject) => setTimeout(() => reject(new Error("connect timeout")), 500)),
    ]);
    await client.ping();
    return wrapRedis(client);
  } catch {
    console.warn("agent-ops: dragonfly unreachable — degraded archive-only mode");
    return null;
  }
}