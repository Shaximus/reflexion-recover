import { describe, expect, it } from "vitest";
import { recoverSeed } from "../../src/seed-recover/engine.js";

const ORACLE = "fortune balcony kiss bottom dream obey repair legal actress hurdle offer dry".split(" ");
// A VALID cosmos address NOT derivable from the oracle phrase (abandon×11+about vector,
// pinned in tests/unit/seed-recover.test.ts) — guarantees found:false so cancellation,
// not discovery, ends the run deterministically.
const NON_MATCHING_COSMOS = "cosmos19rl4cm2hmr8afy4kldpxz3fka4jguq0auqdal4";

describe("recoverSeed cancellation", () => {
  it("stops at a batch boundary when shouldCancel returns true", async () => {
    const phrase = ORACLE.slice();
    phrase[1] = "?"; // 1 unknown → 2048 combinations, fast
    let stop = false;
    const result = await recoverSeed({
      phrase,
      knownAddress: NON_MATCHING_COSMOS,
      coin: "cosmos",
      onProgress: () => { stop = true; },
      shouldCancel: () => stop,
    });
    expect(result.cancelled).toBe(true);
    expect(result.found).toBe(false);
    expect(result.candidatesTested).toBeGreaterThan(0);
  });

  it("defaults cancelled to false and never consults shouldCancel when absent", async () => {
    const phrase = ORACLE.slice();
    phrase[1] = "?";
    const result = await recoverSeed({
      phrase,
      knownAddress: NON_MATCHING_COSMOS,
      coin: "cosmos",
    });
    expect(result.cancelled).toBe(false);
    expect(result.found).toBe(false);
  });
});
