import { describe, it, expect, beforeEach } from "vitest";
import { mkdtempSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { openStore } from "../../src/agent-ops/store.js";
import { createFeedBus } from "../../src/agent-ops/feedbus.js";
import { seedRoster } from "../../src/agent-ops/roster.js";
import { ingestReport } from "../../src/agent-ops/bridge.js";

describe("bridge", () => {
  let store: ReturnType<typeof openStore>;
  let bus: ReturnType<typeof createFeedBus>;
  beforeEach(() => {
    store = openStore(join(mkdtempSync(join(tmpdir(), "br-")), "t.db"));
    bus = createFeedBus({ store, client: null });
    seedRoster(store);
  });
  it("creates a bridge run and appends lines with monotonic seq", async () => {
    const r1 = await ingestReport(store, bus, { slot_id: "slot-coder", run_label: "audit-shard-1", source_agent: "explore", stream: "stdout", lines: ["a", "b"] });
    const r2 = await ingestReport(store, bus, { slot_id: "slot-coder", run_label: "audit-shard-1", source_agent: "explore", stream: "stdout", lines: ["c"] });
    expect(r1.run_id).toBe(r2.run_id);
    expect(store.replayEvents(r1.run_id, 0).map((e) => e.line)).toEqual(["a", "b", "c"]);
    expect(store.replayEvents(r1.run_id, 0).map((e) => e.seq)).toEqual([1, 2, 3]);
  });
  it("skips duplicate event_ids", async () => {
    await ingestReport(store, bus, { slot_id: "slot-explore", run_label: "L", source_agent: "x", stream: "stdout", lines: ["a", "b"], event_ids: ["e1", "e2"] });
    const dup = await ingestReport(store, bus, { slot_id: "slot-explore", run_label: "L", source_agent: "x", stream: "stdout", lines: ["a", "c"], event_ids: ["e1", "e3"] });
    expect(dup.appended).toBe(1);
    expect(dup.skipped).toBe(1);
    expect(store.replayEvents(dup.run_id, 0).map((e) => e.line)).toEqual(["a", "b", "c"]);
  });
});