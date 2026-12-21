import { describe, it, expect, beforeEach } from "vitest";
import { mkdtempSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { openStore } from "../../../../src/agent-ops/store.js";
import { createFeedBus } from "../../../../src/agent-ops/feedbus.js";
import { seedRoster } from "../../../../src/agent-ops/roster.js";
import { agentOpsRoutes, type AgentOpsDeps } from "./agent-ops.js";

const okExec = { runStep: async () => ({ code: 0, out: "ok\n", err: "" }) };
describe("agent-ops routes", () => {
  let deps: AgentOpsDeps;
  let app: ReturnType<typeof agentOpsRoutes>;
  beforeEach(() => {
    const store = openStore(join(mkdtempSync(join(tmpdir(), "rt-")), "t.db"));
    deps = { store, bus: createFeedBus({ store, client: null }), executor: okExec, token: "tok", bridgeToken: "bridge" };
    seedRoster(store);
    app = agentOpsRoutes(deps);
  });
  it("has no unauthenticated path: mutating routes reject a request with no credentials at all", async () => {
    const body = JSON.stringify({ task: { steps: [{ label: "x", cmd: "true" }] } });
    for (const [path, init] of [
      ["/api/agent-ops/slots/slot-coder/run", { method: "POST", body }],
      ["/api/agent-ops/slots/slot-coder/resume", { method: "POST" }],
      ["/api/agent-ops/report", { method: "POST", body: JSON.stringify({ slot_id: "slot-coder", run_label: "x", source_agent: "a", stream: "stdout", lines: ["x"] }) }],
    ] as const) {
      expect((await app.request(path, init)).status, path).toBe(401);
    }
  });
  it("accepts the bridge token as well as the UI token, and rejects a near miss", async () => {
    const report = JSON.stringify({ slot_id: "slot-coder", run_label: "R", source_agent: "a", stream: "stdout", lines: ["x"] });
    expect((await app.request("/api/agent-ops/report", { method: "POST", headers: { authorization: "Bearer bridge" }, body: report })).status).toBe(202);
    expect((await app.request("/api/agent-ops/report", { method: "POST", headers: { authorization: "Bearer tok" }, body: report })).status).toBe(202);
    expect((await app.request("/api/agent-ops/report", { method: "POST", headers: { authorization: "Bearer toK" }, body: report })).status).toBe(401);
    expect((await app.request("/api/agent-ops/report", { method: "POST", headers: { authorization: "Bearer " }, body: report })).status).toBe(401);
  });
  it("lists seeded slots", async () => {
    const res = await app.request("/api/agent-ops/slots");
    const body = await res.json() as { slots: { id: string }[] };
    expect(body.slots.map((s) => s.id)).toContain("slot-coder");
  });
  it("rejects bridge report with bad token", async () => {
    const res = await app.request("/api/agent-ops/report", { method: "POST", headers: { authorization: "Bearer wrong" }, body: JSON.stringify({ slot_id: "slot-coder", run_label: "L", source_agent: "x", stream: "stdout", lines: ["a"] }) });
    expect(res.status).toBe(401);
  });
  it("rejects run and resume with bad token, accepts run with good token", async () => {
    const bad = await app.request("/api/agent-ops/slots/slot-coder/run", { method: "POST", headers: { authorization: "Bearer wrong" }, body: JSON.stringify({ task: { steps: [{ label: "s", cmd: "true" }] } }) });
    expect(bad.status).toBe(401);
    const badResume = await app.request("/api/agent-ops/slots/slot-coder/resume", { method: "POST", headers: { authorization: "Bearer wrong" } });
    expect(badResume.status).toBe(401);
    const good = await app.request("/api/agent-ops/slots/slot-coder/run", { method: "POST", headers: { authorization: "Bearer tok" }, body: JSON.stringify({ task: { steps: [{ label: "s", cmd: "true" }] } }) });
    expect(good.status).toBe(202);
    const body = await good.json() as { run: { status: string } };
    expect(body.run.status).toBe("completed");
  });
  it("accepts bridge report with good token and feeds replay", async () => {
    const post = await app.request("/api/agent-ops/report", { method: "POST", headers: { authorization: "Bearer tok" }, body: JSON.stringify({ slot_id: "slot-coder", run_label: "L", source_agent: "x", stream: "stdout", lines: ["a"] }) });
    const { run_id } = await post.json() as { run_id: string };
    const feed = await app.request(`/api/agent-ops/runs/${run_id}/feed?after=0`);
    const body = await feed.json() as { events: { line: string }[] };
    expect(body.events.map((e) => e.line)).toEqual(["a"]);
  });
  it("resume 404s when slot has no resumable run", async () => {
    const res = await app.request("/api/agent-ops/slots/slot-plan/resume", { method: "POST", headers: { authorization: "Bearer tok" } });
    expect(res.status).toBe(404);
  });
  it("summary returns last run and its recent events", async () => {
    await app.request("/api/agent-ops/report", { method: "POST", headers: { authorization: "Bearer tok" }, body: JSON.stringify({ slot_id: "slot-coder", run_label: "S", source_agent: "x", stream: "stdout", lines: ["one"] }) });
    const res = await app.request("/api/agent-ops/slots/slot-coder/summary");
    const body = await res.json() as { lastRun: { id: string } | null; lastEvents: { line: string }[] };
    expect(body.lastRun).not.toBeNull();
    expect(body.lastEvents.map((e) => e.line)).toEqual(["one"]);
  });
});