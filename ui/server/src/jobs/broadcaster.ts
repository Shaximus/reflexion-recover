import type { SseEvent } from "../types.js";
export type { SseEvent };

export class SseBroadcaster {
  private readonly listeners = new Map<string, Set<(e: SseEvent) => void>>();
  private readonly closedJobs = new Set<string>();
  private readonly history = new Map<string, SseEvent[]>();

  publish(jobId: string, e: SseEvent): void {
    const h = this.history.get(jobId) ?? [];
    h.push(e);
    if (h.length > MAX_HISTORY) h.splice(0, h.length - MAX_HISTORY);
    this.history.set(jobId, h);
    if (this.closedJobs.has(jobId)) return;
    for (const cb of this.listeners.get(jobId) ?? []) cb(e);
  }
  subscribe(jobId: string, cb: (e: SseEvent) => void): () => void {
    // Replay buffered events first: a client that connects late (or reloads
    // mid-job) still receives the full event history. This also makes the
    // scripted E2E race-free — a subscribe that lands after the job started
    // still receives every event from the beginning.
    for (const e of this.history.get(jobId) ?? []) cb(e);
    let set = this.listeners.get(jobId);
    if (set === undefined) { set = new Set(); this.listeners.set(jobId, set); }
    set.add(cb);
    return () => { set?.delete(cb); };
  }
  close(jobId: string): void {
    this.closedJobs.add(jobId);
    this.listeners.delete(jobId);
  }
  closed(jobId: string): boolean { return this.closedJobs.has(jobId); }
}

const MAX_HISTORY = 500;

export function encodeSse(e: SseEvent): string {
  return `event: ${e.event}\ndata: ${JSON.stringify(e.data)}\n\n`;
}
