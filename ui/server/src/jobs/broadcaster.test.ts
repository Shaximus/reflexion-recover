import { describe, expect, it } from "vitest";
import { SseBroadcaster } from "./broadcaster.js";

describe("SseBroadcaster", () => {
  it("delivers published events to subscribers in order", () => {
    const b = new SseBroadcaster();
    const seen: string[] = [];
    b.subscribe("j1", (e) => seen.push(e.event));
    b.publish("j1", { event: "progress", data: { n: 1 } });
    b.publish("j1", { event: "done", data: {} });
    expect(seen).toEqual(["progress", "done"]);
  });
  it("unsubscribe stops delivery; unknown-job publishes are no-ops", () => {
    const b = new SseBroadcaster();
    const seen: string[] = [];
    const off = b.subscribe("j1", (e) => seen.push(e.event));
    off();
    b.publish("j1", { event: "progress", data: {} });
    b.publish("other", { event: "progress", data: {} });
    expect(seen).toEqual([]);
    expect(b.closed("j1")).toBe(false);
  });
  it("replays buffered history to late subscribers", () => {
    const b = new SseBroadcaster();
    b.publish("j1", { event: "started", data: {} });
    b.publish("j1", { event: "progress", data: { n: 1 } });
    const seen: string[] = [];
    b.subscribe("j1", (e) => seen.push(e.event));
    expect(seen).toEqual(["started", "progress"]);
  });
});
