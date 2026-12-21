import { describe, expect, it, beforeEach } from "vitest";
import { mkdtempSync, readFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { fileURLToPath } from "node:url";
import { join } from "node:path";
import { createApp } from "../app.js";
import { loadConfig } from "../config.js";
import { JobRegistry } from "../jobs/registry.js";
import { SseBroadcaster } from "../jobs/broadcaster.js";
import { JobService } from "../jobs/runner.js";
import { SecretVault } from "../secrets/vault.js";
import type { UiConfig } from "../types.js";

const here = fileURLToPath(import.meta.url);
// here = <root>/ui/server/src/routes/sync.test.ts ; fixtures live in <root>/tests/fixtures
const FIXTURES = join(here, "..", "..", "..", "..", "..", "tests", "fixtures");
const VAULT = join(FIXTURES, "keplr", "test-vault.json");
const ANSWERS = join(FIXTURES, "keplr", "test-answers.json");

let root: string;

beforeEach(() => {
  root = mkdtempSync(join(tmpdir(), "ui-syncrt-"));
});

function compose(overrides: Partial<UiConfig> = {}) {
  const cfg = loadConfig({ token: null,
    sessionDir: mkdtempSync(join(tmpdir(), "ui-sync-sess-")),
    allowedRoots: [FIXTURES, root],
    ...overrides,
  });
  const registry = new JobRegistry(cfg.sessionDir);
  const broadcaster = new SseBroadcaster();
  const vault = new SecretVault();
  const svc = new JobService(registry, broadcaster, cfg.sessionDir);
  return { cfg, app: createApp(cfg, { jobsService: svc, broadcaster, vault }) };
}

function post(app: HonoLike, path: string, body: unknown) {
  return app.request(path, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(body),
  });
}

type HonoLike = ReturnType<typeof compose>["app"];

describe("POST /api/sync/identify", () => {
  it("identifies the real keplr fixture under an allowed root", async () => {
    const { app } = compose();
    const res = await post(app, "/api/sync/identify", { file: VAULT });
    expect(res.status).toBe(200);
    const body = (await res.json()) as {
      result: { ok: boolean; detected: boolean; type: string; confidence: number; reportLines: string[] };
    };
    expect(body.result.ok).toBe(true);
    expect(body.result.detected).toBe(true);
    expect(typeof body.result.type).toBe("string");
    expect(typeof body.result.confidence).toBe("number");
    expect(Array.isArray(body.result.reportLines)).toBe(true);
  });

  it("rejects paths outside the allowed roots", async () => {
    const { app } = compose();
    const res = await post(app, "/api/sync/identify", { file: "/etc" });
    expect(res.status).toBe(400);
    const body = (await res.json()) as { error: { code: string } };
    expect(body.error.code).toBe("outside-roots");
  });
});

describe("POST /api/sync/decrypt", () => {
  it("recovers the fixture mnemonic into secrets with Cache-Control: no-store", async () => {
    const answers = JSON.parse(readFileSync(ANSWERS, "utf8")) as {
      test_password: string;
      test_mnemonic: string;
    };
    const { app } = compose();
    const res = await post(app, "/api/sync/decrypt", {
      walletFile: VAULT,
      password: answers.test_password,
    });
    expect(res.status).toBe(200);
    expect(res.headers.get("Cache-Control")).toBe("no-store");
    const text = await res.text();
    const body = JSON.parse(text) as {
      result: { ok: boolean; recovered: boolean; mnemonic?: string };
      secrets: { name: string; value: string }[];
    };
    expect(body.result.ok).toBe(true);
    expect(body.result.recovered).toBe(true);
    // The additive mnemonic field is stripped from result...
    expect("mnemonic" in body.result).toBe(false);
    // ...and the secret appears in the body EXACTLY once, inside secrets[].
    expect(body.secrets).toEqual([{ name: "mnemonic", value: answers.test_mnemonic }]);
    expect(text.split(answers.test_mnemonic).length - 1).toBe(1);
  });

  it("reports not_confirmed with empty secrets for a wrong password", async () => {
    const { app } = compose();
    const res = await post(app, "/api/sync/decrypt", {
      walletFile: VAULT,
      password: "wrong-password",
    });
    expect(res.status).toBe(200);
    expect(res.headers.get("Cache-Control")).toBe("no-store");
    const body = (await res.json()) as {
      result: { ok: boolean; status: string; recovered: boolean; mnemonic?: string };
      secrets: { name: string; value: string }[];
    };
    // runDecrypt semantics: a wrong password still completes the chain —
    // ok:true, status "not_confirmed", recovered:false.
    expect(body.result.ok).toBe(true);
    expect(body.result.status).toBe("not_confirmed");
    expect(body.result.recovered).toBe(false);
    expect(body.result.mnemonic).toBeUndefined();
    expect(body.secrets).toEqual([]);
  });
});

// The oracle mnemonic + pinned m/44'/118'/0'/0/0 cosmos address, same vectors
// as tests/unit/path-scanner.test.ts and the Task 1 recovery-suite tests.
const ORACLE_MNEMONIC =
  "fortune balcony kiss bottom dream obey repair legal actress hurdle offer dry";
const ORACLE_COSMOS = "cosmos1nptjyl3hlhnkm786cm98q5rcgje9c7xmjmd456";

describe("POST /api/sync/path-scan", () => {
  it("scans derivation paths, returns no-store, and carries the pinned cosmos address", async () => {
    const { app } = compose();
    const res = await post(app, "/api/sync/path-scan", { mnemonic: ORACLE_MNEMONIC });
    expect(res.status).toBe(200);
    expect(res.headers.get("Cache-Control")).toBe("no-store");
    const body = (await res.json()) as {
      result: {
        ok: boolean;
        groups: { coin: string; scheme: string; addresses: { path: string; address: string }[] }[];
      };
      depth: number;
    };
    expect(body.depth).toBe(5);
    expect(body.result.ok).toBe(true);
    const cosmos = body.result.groups.find((g) => g.coin === "cosmos");
    expect(cosmos).toBeDefined();
    expect(cosmos!.addresses.some((a) => a.address === ORACLE_COSMOS)).toBe(true);
  });

  it("silently clamps depth into 1..20 and echoes the effective depth", async () => {
    const { app } = compose();
    const low = await post(app, "/api/sync/path-scan", { mnemonic: ORACLE_MNEMONIC, coin: "cosmos", depth: 0 });
    expect(low.status).toBe(200);
    expect(((await low.json()) as { depth: number }).depth).toBe(1);
    const high = await post(app, "/api/sync/path-scan", { mnemonic: ORACLE_MNEMONIC, coin: "cosmos", depth: 999 });
    expect(high.status).toBe(200);
    expect(((await high.json()) as { depth: number }).depth).toBe(20);
  });

  it("rejects invalid params (missing mnemonic, bad coin) with a generic 400", async () => {
    const { app } = compose();
    const missing = await post(app, "/api/sync/path-scan", {});
    expect(missing.status).toBe(400);
    const badCoin = await post(app, "/api/sync/path-scan", { mnemonic: ORACLE_MNEMONIC, coin: "doge" });
    expect(badCoin.status).toBe(400);
  });
});

describe("sync timeouts (504)", () => {
  // ROUTE-LEVEL TIMEOUT TEST — why report/pdf: the report command's
  // md-to-pdf render spawns a child process and AWAITS it, so the event loop
  // stays FREE for the ~200ms render (probed: a 1ms timer fires DURING the
  // run). A 1ms configured timeout therefore reliably wins the race. The
  // controller-suggested path-scan d20+all (~740ms) does NOT work: its
  // derivation is fully synchronous, blocking the loop so the timer cannot
  // fire mid-scan — by completion the result is already available (200).
  // All other sync tests here run on the default 30s, which never fires.
  it("returns 504 {code:timeout} when the command exceeds syncTimeoutMs", async () => {
    const { app } = compose({ syncTimeoutMs: 1 });
    const res = await post(app, "/api/sync/report", {
      sessionDir: join(root, "timeout-session"),
      format: "pdf",
    });
    expect(res.status).toBe(504);
    const body = (await res.json()) as { error: { code: string; message: string } };
    expect(body.error.code).toBe("timeout");
    expect(body.error.message).toBe("command exceeded 1ms");
  });
});
