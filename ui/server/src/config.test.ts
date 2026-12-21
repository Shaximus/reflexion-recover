import { afterEach, beforeEach, describe, expect, it } from "vitest";
import { loadConfig } from "./config.js";

describe("loadConfig token", () => {
  const saved = { token: process.env.UI_TOKEN, hosts: process.env.UI_ALLOWED_HOSTS, bridge: process.env.AGENT_OPS_TOKEN, inject: process.env.UI_INJECT_TOKEN };
  beforeEach(() => { delete process.env.UI_TOKEN; delete process.env.UI_ALLOWED_HOSTS; delete process.env.AGENT_OPS_TOKEN; delete process.env.UI_INJECT_TOKEN; });
  afterEach(() => {
    for (const [k, v] of [["UI_TOKEN", saved.token], ["UI_ALLOWED_HOSTS", saved.hosts], ["AGENT_OPS_TOKEN", saved.bridge], ["UI_INJECT_TOKEN", saved.inject]] as const) {
      if (v === undefined) delete process.env[k]; else process.env[k] = v;
    }
  });

  it("generates a random per-boot token when none is configured", () => {
    const a = loadConfig();
    const b = loadConfig();
    expect(a.token).toMatch(/^[0-9a-f]{64}$/);
    expect(a.token).not.toBe(b.token);
    expect(a.tokenGenerated).toBe(true);
  });

  it("uses UI_TOKEN when set and marks it as operator-supplied", () => {
    process.env.UI_TOKEN = "operator-secret";
    const c = loadConfig();
    expect(c.token).toBe("operator-secret");
    expect(c.tokenGenerated).toBe(false);
  });

  it("treats an empty UI_TOKEN as unset (an empty secret must never mean 'no auth')", () => {
    process.env.UI_TOKEN = "";
    expect(loadConfig().token).toMatch(/^[0-9a-f]{64}$/);
  });

  it("only an explicit null override disables auth (code-level, never reachable from env or HTTP)", () => {
    expect(loadConfig({ token: null }).token).toBeNull();
  });

  it("reads extra allowed Host values and the optional bridge token from the environment", () => {
    process.env.UI_ALLOWED_HOSTS = "ark.lan:4310, ark:4310";
    process.env.AGENT_OPS_TOKEN = "bridge-secret";
    const c = loadConfig();
    expect(c.allowedHosts).toEqual(["ark.lan:4310", "ark:4310"]);
    expect(c.bridgeToken).toBe("bridge-secret");
  });

  it("keeps token injection off unless UI_INJECT_TOKEN=1", () => {
    expect(loadConfig().injectToken).toBe(false);
    process.env.UI_INJECT_TOKEN = "0";
    expect(loadConfig().injectToken).toBe(false);
    process.env.UI_INJECT_TOKEN = "yes please";
    expect(loadConfig().injectToken).toBe(false);
    process.env.UI_INJECT_TOKEN = "1";
    expect(loadConfig().injectToken).toBe(true);
  });
});
