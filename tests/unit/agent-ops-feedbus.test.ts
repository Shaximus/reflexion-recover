import { describe, it, expect, beforeEach } from "vitest";
import { mkdtempSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { openStore } from "../../src/agent-ops/store.js";
import { createFeedBus, streamKey, type RedisLike } from "../../src/agent-ops/feedbus.js";
import type { FeedEvent } from "../../src/agent-ops/types.js";

class FakeRedis implements RedisLike {
  streams = new Map<string, { id: string; fields: Record<string, string> }[]>();
  subs: { pattern: string; cb: (ch: string, msg: string) => void }[] = [];
  async xAdd(key: string, id: string, fields: Record<string, string>) {
    if (!this.streams.has(key)) this.streams.set(key, []);
    this.streams.get(key)!.push({ id, fields });
    return id;
  }
  async xRead(keys: Record<string, string>) {
    const out: Record<string, [string, Record<string, string>][]> = {};
    for (const k of Object.keys(keys)) out[k] = (this.streams.get(k) ?? []).map(({ id, fields }) => [id, fields] as [string, Record<string, string>]);
    return out;
  }
  async xTrim(key: string, o: { MAXLEN?: number }) {
    const l = this.streams.get(key) ?? [];
    if (o.MAXLEN === 0) this.streams.set(key, []);
    else if (o.MAXLEN) this.streams.set(key, l.slice(-o.MAXLEN));
  }
  async publish(ch: string, m: string) { for (const s of this.subs) if (s.pattern === ch) s.cb(ch, m); return 1; }
  async pSubscribe(p: string, cb: (ch: string, msg: string) => void) { this.subs.push({ pattern: p, cb }); return 1; }
  async quit() { this.subs = []; }
}
const ev = (runId: string, seq: number, line: string): FeedEvent => ({ run_id: runId, seq, utc: "t", source: "a", stream: "stdout", line, meta: null });

describe("feedbus", () => {
  let store: ReturnType<typeof openStore>;
  beforeEach(() => {
    store = openStore(join(mkdtempSync(join(tmpdir(), "fb-")), "t.db"));
    store.insertSlot({ id: "s1", name: "s1", role: "t", kind: "operator", created_at: "t" });
    store.insertRun({ id: "r1", slot_id: "s1", task_id: null, kind: "bridge", status: "running", started_at: "t", ended_at: null, resume_of: null, label: null, params: null });
  });
  it("degraded mode: publish writes archive only, replay reads it back", async () => {
    const bus = createFeedBus({ store, client: null });
    expect(bus.degraded()).toBe(true);
    await bus.publish("r1", "s1", [ev("r1", 1, "x"), ev("r1", 2, "y")]);
    expect(store.replayEvents("r1", 0).map((e) => e.line)).toEqual(["x", "y"]);
    expect((await bus.replay("r1", 1)).map((e) => e.line)).toEqual(["y"]);
  });
  it("live mode: publish fans out on channels; drain archives and trims", async () => {
    const fake = new FakeRedis();
    const bus = createFeedBus({ store, client: fake });
    expect(bus.degraded()).toBe(false);
    const got: FeedEvent[] = [];
    await bus.subscribe(`feed:slot:s1`, (e) => got.push(e));
    await bus.publish("r1", "s1", [ev("r1", 1, "x")]);
    expect(got.map((e) => e.line)).toEqual(["x"]);
    // auto-drain on publish: archive already holds the row, live stream emptied
    expect(store.replayEvents("r1", 0).map((e) => e.line)).toEqual(["x"]);
    expect((fake.streams.get(streamKey("r1")) ?? []).length).toBe(0);
    const n = await bus.drain("r1");
    expect(n).toBe(0);
  });
  it("live replay merges stream + archive deduped by seq", async () => {
    const fake = new FakeRedis();
    const bus = createFeedBus({ store, client: fake });
    await bus.publish("r1", "s1", [ev("r1", 1, "x")]);
    await bus.drain("r1");
    await bus.publish("r1", "s1", [ev("r1", 2, "y")]);
    const merged = await bus.replay("r1", 0);
    expect(merged.map((e) => e.line)).toEqual(["x", "y"]);
  });
});