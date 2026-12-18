import { describe, it, expect, beforeEach } from "vitest";
import { mkdtempSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { openStore } from "../../src/agent-ops/store.js";
import type { FeedEvent, Run } from "../../src/agent-ops/types.js";

let store: ReturnType<typeof openStore>;
beforeEach(() => {
  store = openStore(join(mkdtempSync(join(tmpdir(), "ao-")), "t.db"));
  store.insertSlot({ id: "s1", name: "s1", role: "test", kind: "operator", created_at: "t" });
  store.insertSlot({ id: "s2", name: "s2", role: "test", kind: "operator", created_at: "t" });
});

const run = (id: string): Run => ({ id, slot_id: "s1", task_id: null, kind: "bridge", status: "running", started_at: "t0", ended_at: null, resume_of: null, label: "L1", params: null });
const ev = (runId: string, seq: number, line: string): FeedEvent => ({ run_id: runId, seq, utc: "t", source: "agent", stream: "stdout", line, meta: { event_id: `e${seq}` } });

describe("store", () => {
  it("appends and replays events in seq order after a cursor", () => {
    store.insertRun(run("r1"));
    store.appendEvents("r1", [ev("r1", 2, "b"), ev("r1", 1, "a")]);
    const all = store.replayEvents("r1", 0);
    expect(all.map((e) => e.line)).toEqual(["a", "b"]);
    expect(store.replayEvents("r1", 1).map((e) => e.seq)).toEqual([2]);
  });
  it("nextSeq is monotonic per run and isolated across runs", () => {
    store.insertRun(run("r1")); store.insertRun({ ...run("r2"), slot_id: "s2" });
    expect(store.nextSeq("r1")).toBe(1);
    store.appendEvents("r1", [ev("r1", 1, "x")]);
    expect(store.nextSeq("r1")).toBe(2);
    expect(store.nextSeq("r2")).toBe(1);
  });
  it("runByLabel finds bridge runs by slot+label", () => {
    store.insertRun(run("r1"));
    expect(store.runByLabel("s1", "L1")?.id).toBe("r1");
    expect(store.runByLabel("s1", "nope")).toBeUndefined();
  });
  it("lastRunForSlot returns newest run", () => {
    store.insertRun(run("r1"));
    store.insertRun({ ...run("r2"), started_at: "t1" });
    expect(store.lastRunForSlot("s1")?.id).toBe("r2");
  });
  it("hasEventId detects duplicate event_ids for bridge idempotency", () => {
    store.insertRun(run("r1"));
    store.appendEvents("r1", [ev("r1", 1, "x")]);
    expect(store.hasEventId("r1", "e1")).toBe(true);
    expect(store.hasEventId("r1", "zz")).toBe(false);
  });
  it("terminal scrollback replays after a cursor", () => {
    store.insertSession({ id: "t1", created_at: "t", last_active: "t" });
    const s1 = store.appendTerm("t1", "t", "hello");
    store.appendTerm("t1", "t", "world");
    expect(store.replayTerm("t1", 0).map((r) => r.chunk)).toEqual(["hello", "world"]);
    expect(store.replayTerm("t1", s1).map((r) => r.chunk)).toEqual(["world"]);
  });
});