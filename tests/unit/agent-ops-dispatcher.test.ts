import { describe, it, expect, beforeEach } from "vitest";
import { mkdtempSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { openStore } from "../../src/agent-ops/store.js";
import { createFeedBus } from "../../src/agent-ops/feedbus.js";
import { seedRoster } from "../../src/agent-ops/roster.js";
import { dispatch, resume, interpolate, type Executor } from "../../src/agent-ops/dispatcher.js";
import type { TaskDef } from "../../src/agent-ops/types.js";

const task: TaskDef = { steps: [
  { label: "s1", cmd: "echo {{name}}" },
  { label: "s2", cmd: "exit 3" },
]};
const okExec: Executor = { runStep: async (cmd) => ({ code: 0, out: `out:${cmd}\nline2`, err: "" }) };
const failExec: Executor = { runStep: async (cmd) => cmd.includes("exit 3") ? { code: 3, out: "", err: "boom" } : { code: 0, out: "", err: "" } };

describe("dispatcher", () => {
  let store: ReturnType<typeof openStore>;
  let bus: ReturnType<typeof createFeedBus>;
  beforeEach(() => {
    store = openStore(join(mkdtempSync(join(tmpdir(), "dp-")), "t.db"));
    bus = createFeedBus({ store, client: null });
    seedRoster(store);
  });
  it("interpolate substitutes and throws on missing", () => {
    expect(interpolate("echo {{name}}", { name: "x" })).toBe("echo x");
    expect(() => interpolate("echo {{missing}}", {})).toThrow(/missing/);
  });
  it("dispatch emits ordered feed and completes", async () => {
    const run = await dispatch(store, bus, { slotId: "slot-coder", task, taskId: null, kind: "dispatch", params: { name: "x" }, executor: okExec });
    expect(run.status).toBe("completed");
    const lines = store.replayEvents(run.id, 0).map((e) => `${e.stream}:${e.line}`);
    expect(lines[0]).toBe("status:run started");
    expect(lines).toContain("stdout:out:echo x");
    expect(lines.at(-1)).toBe("status:run completed");
    const seqs = store.replayEvents(run.id, 0).map((e) => e.seq);
    expect(seqs).toEqual([...seqs].sort((a, b) => a - b));
  });
  it("dispatch failure marks run failed and aborts later steps", async () => {
    const run = await dispatch(store, bus, { slotId: "slot-coder", task, taskId: null, kind: "dispatch", params: { name: "x" }, executor: failExec });
    expect(run.status).toBe("failed");
    expect(store.replayEvents(run.id, 0).map((e) => e.line)).toContain("boom");
  });
  it("resume links resume_of and re-dispatches with original params", async () => {
    store.insertTask({ id: "t1", slot_id: "slot-coder", name: "demo", definition: task, created_at: "t", updated_at: "t" });
    const first = await dispatch(store, bus, { slotId: "slot-coder", task, taskId: "t1", kind: "dispatch", params: { name: "x" }, executor: okExec });
    const second = await resume(store, bus, "slot-coder", okExec);
    expect(second.resume_of).toBe(first.id);
    expect(second.task_id).toBe("t1");
    expect(second.status).toBe("completed");
    expect(second.params).toEqual({ name: "x" });
  });
});