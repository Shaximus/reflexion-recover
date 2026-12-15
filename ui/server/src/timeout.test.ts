import { afterAll, describe, expect, it, vi } from "vitest";
import { loadConfig } from "./config.js";
import { DEFAULT_SYNC_TIMEOUT_MS, TimeoutError, withTimeout } from "./timeout.js";

describe("withTimeout", () => {
  it("passes a fast resolution through unchanged", async () => {
    await expect(withTimeout(Promise.resolve("ok"), 1000)).resolves.toBe("ok");
  });

  it("propagates a fast rejection unchanged", async () => {
    await expect(withTimeout(Promise.reject(new Error("boom")), 1000)).rejects.toThrow("boom");
  });

  it("rejects a never-resolving promise with a typed TimeoutError after the injected ms", async () => {
    const started = Date.now();
    const err = await withTimeout(new Promise<never>(() => {}), 20).catch((e: unknown) => e);
    expect(err).toBeInstanceOf(TimeoutError);
    expect((err as TimeoutError).timeoutMs).toBe(20);
    expect((err as Error).message).toBe("command exceeded 20ms");
    expect(Date.now() - started).toBeGreaterThanOrEqual(15);
  });

  it("keeps a late rejection of an abandoned promise silent (no unhandled rejection)", async () => {
    let rejectLate: (e: Error) => void = () => {};
    const late = new Promise<never>((_resolve, reject) => {
      rejectLate = reject;
    });
    const unhandled: unknown[] = [];
    const listener = (reason: unknown): void => {
      unhandled.push(reason);
    };
    process.on("unhandledRejection", listener);
    try {
      await expect(withTimeout(late, 10)).rejects.toBeInstanceOf(TimeoutError);
      // The race is over but `late` is still pending — reject it now, the
      // abandoned-promise case. A full timer turn gives Node the chance to
      // report it as unhandled if the helper's noop catch were missing.
      rejectLate(new Error("late failure"));
      await new Promise((resolve) => setTimeout(resolve, 20));
      expect(unhandled).toEqual([]);
    } finally {
      process.off("unhandledRejection", listener);
    }
  });

  it("clears its timer once the race settles (no stray timer keeps the server alive)", async () => {
    vi.useFakeTimers();
    try {
      expect(vi.getTimerCount()).toBe(0);
      const settled = withTimeout(Promise.resolve(1), 5000);
      expect(vi.getTimerCount()).toBe(1);
      await settled;
      expect(vi.getTimerCount()).toBe(0);
    } finally {
      vi.useRealTimers();
    }
  });
});

describe("loadConfig syncTimeoutMs", () => {
  const saved = process.env.SYNC_TIMEOUT_MS;
  afterAll(() => {
    if (saved === undefined) delete process.env.SYNC_TIMEOUT_MS;
    else process.env.SYNC_TIMEOUT_MS = saved;
  });

  it("defaults to DEFAULT_SYNC_TIMEOUT_MS (30000)", () => {
    delete process.env.SYNC_TIMEOUT_MS;
    expect(loadConfig().syncTimeoutMs).toBe(DEFAULT_SYNC_TIMEOUT_MS);
    expect(DEFAULT_SYNC_TIMEOUT_MS).toBe(30000);
  });

  it("honors the SYNC_TIMEOUT_MS env var and the overrides (override wins)", () => {
    process.env.SYNC_TIMEOUT_MS = "1234";
    expect(loadConfig().syncTimeoutMs).toBe(1234);
    expect(loadConfig({ syncTimeoutMs: 9 }).syncTimeoutMs).toBe(9);
  });
});
