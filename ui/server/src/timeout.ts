/** Default wall-clock budget for a sync command (env SYNC_TIMEOUT_MS overrides). */
export const DEFAULT_SYNC_TIMEOUT_MS = 30000;

/**
 * Typed rejection for a sync command that exceeded its timeout budget.
 * message is the exact 504 body text: `command exceeded <n>ms`.
 */
export class TimeoutError extends Error {
  readonly timeoutMs: number;
  constructor(timeoutMs: number) {
    super(`command exceeded ${timeoutMs}ms`);
    this.name = "TimeoutError";
    this.timeoutMs = timeoutMs;
  }
}

/**
 * Race a command promise against a timer (Promise.race semantics — no
 * cancellation anywhere): resolves with the command's value; if the timer
 * wins first it REJECTS with a TimeoutError.
 *
 * The abandoned promise keeps running to completion and its result is
 * discarded; a noop `.catch(() => {})` is attached to it so a late rejection
 * can never surface as an unhandled rejection. The timer is cleared as soon
 * as the race settles, so no stray timer keeps the server alive.
 *
 * NOTE: the timer only fires when the event loop is free. A fully
 * synchronous command (e.g. path-scan derivation) blocks the loop until it
 * finishes; by then its result is already available, so such commands answer
 * with the result rather than a 504. The timeout protects against async
 * waits (child processes, promise-chained IO), which is the shape a hanging
 * sync command actually takes here.
 */
export function withTimeout<T>(promise: Promise<T>, ms: number): Promise<T> {
  let handle: ReturnType<typeof setTimeout> | undefined;
  const timer = new Promise<never>((_resolve, reject) => {
    handle = setTimeout(() => reject(new TimeoutError(ms)), ms);
  });
  promise.catch(() => {});
  return Promise.race([promise, timer]).finally(() => {
    if (handle !== undefined) clearTimeout(handle);
  });
}
