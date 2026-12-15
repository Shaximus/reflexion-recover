/**
 * Yield the event loop once so concurrent SSE/REST requests can be served
 * mid-run. Engines call this once per verified batch (crack/passphrase/brain)
 * and per enumeration chunk (key-forensics repair) so a long synchronous
 * workload never starves the server. The cost is one macrotask turn per
 * batch/chunk — negligible against batch workloads, and the reason live
 * counters stream instead of arriving in an end-of-run burst (M4 T7).
 */
export async function yieldToEventLoop(): Promise<void> {
  await new Promise<void>((resolve) => setImmediate(resolve));
}
