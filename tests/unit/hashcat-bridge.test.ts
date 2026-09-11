// hashcat-bridge unit tests.
//
// The bridge is OFFLINE ONLY: it spawns a local `hashcat` binary and never
// touches the network. The suite is robust to whether hashcat is installed:
//   - isHashcatAvailable() must always return a boolean without throwing
//     (false is a valid result — hashcat is often not installed).
//   - runHashcat() must resolve to null (never throw, never hang) when hashcat
//     is unavailable; we force that deterministically by clearing PATH.
//   - runHashcat() must resolve quickly with no candidates (empty guard).
//
// A sentinel Promise.race ensures a hang would surface as a failure, so the
// bridge's timeout/guard is actually exercised.

import { describe, it, expect } from "vitest";
import {
  isHashcatAvailable,
  runHashcat,
  HASHCAT_MODES,
} from "../../src/crack/hashcat-bridge.js";

describe("hashcat bridge", () => {
  it("isHashcatAvailable() returns a boolean without throwing", () => {
    expect(() => isHashcatAvailable()).not.toThrow();
    expect(typeof isHashcatAvailable()).toBe("boolean");
  });

  it("runHashcat() resolves to null when hashcat is unavailable (no throw, no hang)", async () => {
    const origPath = process.env.PATH;
    // Force "unavailable": with an empty PATH, neither `hashcat` nor `which`
    // resolve, so isHashcatAvailable() -> false and runHashcat() -> null.
    process.env.PATH = "";
    try {
      expect(isHashcatAvailable()).toBe(false);

      const start = Date.now();
      const result = await Promise.race([
        runHashcat(11700, Buffer.from("00112233", "hex"), ["a", "b", "c"]),
        new Promise<string | null>((resolve) => {
          // If we hang past 10s, resolve the sentinel so the assertion fails.
          setTimeout(() => resolve("HANG"), 10_000);
        }),
      ]);
      const elapsed = Date.now() - start;

      expect(result).toBeNull();
      expect(elapsed).toBeLessThan(10_000);
    } finally {
      process.env.PATH = origPath;
    }
  });

  it("runHashcat() returns null immediately with no candidates (fast guard)", async () => {
    const start = Date.now();
    const result = await runHashcat(11700, Buffer.from("deadbeef", "hex"), []);
    expect(result).toBeNull();
    expect(Date.now() - start).toBeLessThan(3000);
  });

  it("runHashcat() never throws and resolves to null or a string", async () => {
    // Whatever the machine state, the guarded contract holds: a resolved value.
    const result = await runHashcat(11300, Buffer.from("cafe", "hex"), []);
    expect(result === null || typeof result === "string").toBe(true);
  });

  it("HASHCAT_MODES documents the expected modes", () => {
    expect(HASHCAT_MODES.bitcoin).toBe(11300);
    expect(HASHCAT_MODES.electrum).toBe(16600);
    expect(HASHCAT_MODES.scrypt).toBe(11700);
    expect(HASHCAT_MODES.bip38).toBe(11700);
  });
});
