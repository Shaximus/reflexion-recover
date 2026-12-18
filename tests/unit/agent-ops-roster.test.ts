import { describe, it, expect } from "vitest";
import { mkdtempSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { openStore } from "../../src/agent-ops/store.js";
import { seedRoster, ROSTER_ROLES } from "../../src/agent-ops/roster.js";

describe("roster", () => {
  it("seeds roster + operator slots idempotently", () => {
    const store = openStore(join(mkdtempSync(join(tmpdir(), "ro-")), "t.db"));
    const first = seedRoster(store);
    expect(first.map((s) => s.id)).toEqual(["slot-coder", "slot-explore", "slot-plan", "slot-verify", "slot-operator"]);
    const second = seedRoster(store);
    expect(second).toEqual(first);
    expect(store.listSlots().length).toBe(5);
    expect(ROSTER_ROLES).toEqual(["coder", "explore", "plan", "verify"]);
  });
});