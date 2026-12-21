import { describe, expect, it, vi } from "vitest";
import { mkdtempSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { createApp } from "./app.js";
import { isLoopback, tokenMatches } from "./auth.js";
import { loadConfig } from "./config.js";
import { JobRegistry } from "./jobs/registry.js";
import { SseBroadcaster } from "./jobs/broadcaster.js";
import { JobService } from "./jobs/runner.js";
import { SecretVault } from "./secrets/vault.js";

function compose(overrides: { host?: string; token?: string | null; clientDir?: string } = {}) {
  // Keep the "no token" case deterministic regardless of ambient UI_TOKEN.
  delete process.env.UI_TOKEN;
  const cfg = loadConfig({ sessionDir: mkdtempSync(join(tmpdir(), "ui-auth-test-")), ...overrides });
  const registry = new JobRegistry(cfg.sessionDir);
  const broadcaster = new SseBroadcaster();
  const vault = new SecretVault();
  const svc = new JobService(registry, broadcaster, cfg.sessionDir);
  const deps = { jobsService: svc, broadcaster, vault };
  return { cfg, deps };
}

describe("tokenMatches", () => {
  it("accepts exact matches only", () => {
    expect(tokenMatches("s3cret", "s3cret")).toBe(true);
    expect(tokenMatches("s3cret", "s3cre")).toBe(false);
    expect(tokenMatches("s3cret", "s3cret2")).toBe(false);
    expect(tokenMatches("", "")).toBe(true);
  });
});

describe("isLoopback", () => {
  it("recognizes the three loopback hosts only", () => {
    expect(isLoopback("127.0.0.1")).toBe(true);
    expect(isLoopback("localhost")).toBe(true);
    expect(isLoopback("::1")).toBe(true);
    expect(isLoopback("0.0.0.0")).toBe(false);
  });
});

describe("auth middleware — non-loopback with token (0.0.0.0 + s3cret)", () => {
  it("rejects /api/jobs without a token", async () => {
    const { cfg, deps } = compose({ host: "0.0.0.0", token: "s3cret" });
    const app = createApp(cfg, deps);
    const res = await app.request("/api/jobs");
    expect(res.status).toBe(401);
    const body = (await res.json()) as { error: { code: string } };
    expect(body.error.code).toBe("unauthorized");
  });

  it("accepts the Bearer header", async () => {
    const { cfg, deps } = compose({ host: "0.0.0.0", token: "s3cret" });
    const app = createApp(cfg, deps);
    const res = await app.request("/api/jobs", { headers: { Authorization: "Bearer s3cret" } });
    expect(res.status).toBe(200);
  });

  it("accepts the ?token= query form", async () => {
    const { cfg, deps } = compose({ host: "0.0.0.0", token: "s3cret" });
    const app = createApp(cfg, deps);
    const res = await app.request("/api/jobs?token=s3cret");
    expect(res.status).toBe(200);
  });

  it("rejects a wrong token (both forms)", async () => {
    const { cfg, deps } = compose({ host: "0.0.0.0", token: "s3cret" });
    const app = createApp(cfg, deps);
    const res = await app.request("/api/jobs", { headers: { Authorization: "Bearer wrong" } });
    expect(res.status).toBe(401);
    const bad = await app.request("/api/jobs?token=wrong");
    expect(bad.status).toBe(401);
  });

  it("leaves /api/health ungated", async () => {
    const { cfg, deps } = compose({ host: "0.0.0.0", token: "s3cret" });
    const app = createApp(cfg, deps);
    const res = await app.request("/api/health");
    expect(res.status).toBe(200);
  });

  it("never 401s non-/api paths (static SPA shell stays loadable for TokenGate)", async () => {
    const { cfg, deps } = compose({ host: "0.0.0.0", token: "s3cret" });
    const app = createApp(cfg, deps);
    // Whether the built bundle exists at cfg.clientDir varies per checkout;
    // the invariant is the middleware must not gate these (401 = gated).
    for (const path of ["/", "/assets/app.js", "/anything"]) {
      const res = await app.request(path);
      expect(res.status, path).not.toBe(401);
    }
  });
});

const JSON_HDR = { "Content-Type": "application/json" };

describe("auth middleware — always on (no loopback or tokenless bypass)", () => {
  it("a loopback bind with a configured token requires it", async () => {
    const { cfg, deps } = compose({ host: "127.0.0.1", token: "s3cret" });
    const app = createApp(cfg, deps);
    expect((await app.request("/api/jobs")).status).toBe(401);
    expect((await app.request("/api/jobs", { headers: { Authorization: "Bearer s3cret" } })).status).toBe(200);
    expect((await app.request("/api/jobs?token=s3cret")).status).toBe(200);
  });

  it("a config that names no token still requires the generated per-boot one", async () => {
    for (const host of ["127.0.0.1", "0.0.0.0"]) {
      const { cfg, deps } = compose({ host });
      expect(cfg.token, host).toMatch(/^[0-9a-f]{64}$/);
      const app = createApp(cfg, deps);
      expect((await app.request("/api/jobs")).status, host).toBe(401);
      expect((await app.request("/api/jobs", { headers: { Authorization: `Bearer ${cfg.token}` } })).status, host).toBe(200);
    }
  });

  it("only an explicit token:null turns auth off (embedding and tests, never the CLI entry)", async () => {
    const { cfg, deps } = compose({ token: null });
    expect((await createApp(cfg, deps).request("/api/jobs")).status).toBe(200);
  });
});

describe("host header guard (DNS rebinding)", () => {
  it("rejects a foreign Host on every route, including health and the SPA shell", async () => {
    const { cfg, deps } = compose({ token: "s3cret" });
    const app = createApp(cfg, deps);
    for (const path of ["/api/health", "/api/jobs", "/", "/anything"]) {
      const res = await app.request(path, { headers: { host: "evil.example", Authorization: "Bearer s3cret" } });
      expect(res.status, path).toBe(403);
      expect(((await res.json()) as { error: { code: string } }).error.code, path).toBe("forbidden-host");
    }
  });

  it("accepts the loopback spellings of the listening address", async () => {
    const { cfg, deps } = compose({ token: "s3cret" });
    const app = createApp(cfg, deps);
    for (const host of [`localhost:${cfg.port}`, `127.0.0.1:${cfg.port}`, `[::1]:${cfg.port}`]) {
      expect((await app.request("/api/health", { headers: { host } })).status, host).toBe(200);
    }
  });
});

describe("CSRF guard on mutating requests", () => {
  const post = (app: ReturnType<typeof createApp>, headers: Record<string, string>) =>
    app.request("/api/jobs", { method: "POST", headers: { ...JSON_HDR, Authorization: "Bearer s3cret", ...headers }, body: "{}" });

  it("rejects a cross-origin browser POST even when it carries a valid token", async () => {
    const { cfg, deps } = compose({ token: "s3cret" });
    const app = createApp(cfg, deps);
    const cases: Record<string, string>[] = [{ Origin: "https://evil.example" }, { Origin: "null" }, { "Sec-Fetch-Site": "cross-site" }, { "Sec-Fetch-Site": "same-site" }];
    for (const headers of cases) {
      const res = await post(app, headers);
      expect(res.status, JSON.stringify(headers)).toBe(403);
      expect(((await res.json()) as { error: { code: string } }).error.code).toBe("forbidden-origin");
    }
  });

  it("lets the UI's own origin and header-less clients through to the handler", async () => {
    const { cfg, deps } = compose({ token: "s3cret" });
    const app = createApp(cfg, deps);
    const cases: Record<string, string>[] = [{ Origin: `http://localhost:${cfg.port}` }, { "Sec-Fetch-Site": "same-origin" }, {}];
    for (const headers of cases) {
      const res = await post(app, headers);
      expect([401, 403, 415], JSON.stringify(headers)).not.toContain(res.status);
    }
  });
});

describe("content-type on mutating requests with a body", () => {
  const send = (app: ReturnType<typeof createApp>, headers: Record<string, string>, body?: string) =>
    // app.request() skips the HTTP layer, so add the Content-Length a real client would send with a body.
    app.request("/api/jobs", { method: "POST", headers: { Authorization: "Bearer s3cret", ...(body === undefined ? {} : { "Content-Length": String(body.length) }), ...headers }, ...(body === undefined ? {} : { body }) });

  it("rejects a body that is not declared as JSON (blocks CORS-free text/plain form posts)", async () => {
    const { cfg, deps } = compose({ token: "s3cret" });
    const app = createApp(cfg, deps);
    expect((await send(app, { "Content-Type": "text/plain" }, "{}")).status).toBe(415);
    expect((await send(app, {}, "{}")).status).toBe(415);
    expect((await send(app, { "Content-Type": "application/x-www-form-urlencoded" }, "a=b")).status).toBe(415);
  });

  it("accepts JSON (with a charset) and body-less posts", async () => {
    const { cfg, deps } = compose({ token: "s3cret" });
    const app = createApp(cfg, deps);
    expect((await send(app, { "Content-Type": "application/json; charset=utf-8" }, "{}")).status).not.toBe(415);
    expect((await send(app, {})).status).not.toBe(415);
  });
});

describe("denied requests are logged without secrets", () => {
  it("logs method and path only: no query string, no Authorization value", async () => {
    const warn = vi.spyOn(console, "warn").mockImplementation(() => undefined);
    try {
      const { cfg, deps } = compose({ token: "s3cret" });
      const app = createApp(cfg, deps);
      await app.request("/api/jobs?token=WRONGQUERYSECRET");
      await app.request("/api/jobs", { headers: { Authorization: "Bearer WRONGHEADERSECRET" } });
      await app.request("/api/health", { headers: { host: "evil.example" } });
      const logged = warn.mock.calls.map((c) => c.map(String).join(" ")).join("\n");
      expect(logged).toMatch(/denied/);
      expect(logged).toContain("/api/jobs");
      expect(logged).not.toContain("WRONGQUERYSECRET");
      expect(logged).not.toContain("WRONGHEADERSECRET");
      expect(logged).not.toContain("s3cret");
    } finally {
      warn.mockRestore();
    }
  });
});

describe("token delivery to the SPA shell (opt-in: an unauthenticated page must not hand out the credential)", () => {
  function clientDirWithIndex(): string {
    const dir = mkdtempSync(join(tmpdir(), "ui-client-"));
    writeFileSync(join(dir, "index.html"), "<!doctype html><html><head><title>x</title></head><body><div id=root></div></body></html>");
    return dir;
  }
  const withInject = (overrides: Parameters<typeof compose>[0]) => {
    const c = compose(overrides);
    c.cfg.injectToken = true;
    return c;
  };

  it("does NOT put the token in the page by default: any local process can GET it, which would defeat the 0600 token file", async () => {
    const { cfg, deps } = compose({ token: "s3cret", clientDir: clientDirWithIndex() });
    expect(cfg.injectToken).toBeFalsy();
    const app = createApp(cfg, deps);
    for (const path of ["/", "/xray", "/index.html"]) {
      const res = await app.request(path);
      expect(res.status, path).toBe(200);
      const text = await res.text();
      expect(text, path).not.toContain("s3cret");
      expect(text, path).not.toContain("reflexion-ui-token");
    }
  });

  const NAV = { "Sec-Fetch-Dest": "document", "Sec-Fetch-Site": "none" };

  it("injects it, uncached, only when the operator opts in on a loopback bind, for a browser page navigation", async () => {
    const { cfg, deps } = withInject({ token: "s3cret", clientDir: clientDirWithIndex() });
    const app = createApp(cfg, deps);
    for (const path of ["/", "/xray", "/index.html"]) {
      const res = await app.request(path, { headers: NAV });
      expect(res.status, path).toBe(200);
      expect(await res.text(), path).toContain('<meta name="reflexion-ui-token" content="s3cret">');
      expect(res.headers.get("cache-control"), path).toMatch(/no-store/);
    }
  });

  it("even when opted in, hands the token only to a browser document navigation (not curl, scripts, or sub-resource loads)", async () => {
    const { cfg, deps } = withInject({ token: "s3cret", clientDir: clientDirWithIndex() });
    const app = createApp(cfg, deps);
    const none: Record<string, string>[] = [{}, { "Sec-Fetch-Dest": "script", "Sec-Fetch-Site": "same-origin" }, { "Sec-Fetch-Dest": "iframe", "Sec-Fetch-Site": "same-origin" }, { "Sec-Fetch-Dest": "document", "Sec-Fetch-Site": "cross-site" }, { "Sec-Fetch-Dest": "document", "Sec-Fetch-Site": "same-site" }];
    for (const headers of none) expect(await (await app.request("/", { headers })).text(), JSON.stringify(headers)).not.toContain("s3cret");
    for (const site of ["none", "same-origin"]) {
      expect(await (await app.request("/", { headers: { "Sec-Fetch-Dest": "document", "Sec-Fetch-Site": site } })).text(), site).toContain("s3cret");
    }
  });

  it("never hands it to a Host the operator allow-listed for a reverse proxy: the bind is loopback but the client may not be", async () => {
    const { cfg, deps } = withInject({ token: "s3cret", clientDir: clientDirWithIndex() });
    cfg.allowedHosts = ["proxy.example:4310"];
    const app = createApp(cfg, deps);
    const viaProxy = await app.request("/", { headers: { ...NAV, host: "proxy.example:4310" } });
    expect(viaProxy.status).toBe(200);
    expect(await viaProxy.text()).not.toContain("s3cret");
    expect(await (await app.request("/", { headers: { ...NAV, host: `localhost:${cfg.port}` } })).text()).toContain("s3cret");
  });

  it("never injects it on a non-loopback bind, even when opted in (anyone who can load the page would receive it)", async () => {
    const { cfg, deps } = withInject({ host: "0.0.0.0", token: "s3cret", clientDir: clientDirWithIndex() });
    const text = await (await createApp(cfg, deps).request("/", { headers: NAV })).text();
    expect(text).not.toContain("s3cret");
    expect(text).not.toContain("reflexion-ui-token");
  });

  it("never injects it for a foreign Host, even when opted in", async () => {
    const { cfg, deps } = withInject({ token: "s3cret", clientDir: clientDirWithIndex() });
    const res = await createApp(cfg, deps).request("/", { headers: { ...NAV, host: "evil.example" } });
    expect(res.status).toBe(403);
    expect(await res.text()).not.toContain("s3cret");
  });
});
