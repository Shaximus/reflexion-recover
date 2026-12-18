import type { FeedEvent } from "./types.js";
import type { Store } from "./store.js";

export interface RedisLike {
  xAdd(key: string, id: string, fields: Record<string, string>): Promise<unknown>;
  xRead(keys: Record<string, string>, opts?: { count?: number }): Promise<unknown>;
  xTrim(key: string, opts: { MAXLEN?: number }): Promise<unknown>;
  publish(channel: string, message: string): Promise<unknown>;
  pSubscribe(pattern: string, cb: (ch: string, msg: string) => void): Promise<unknown>;
  quit(): Promise<unknown>;
}
export const streamKey = (runId: string) => `feed:run:${runId}`;
export const slotChannel = (slotId: string) => `feed:slot:${slotId}`;
export const runChannel = (runId: string) => `feed:run:${runId}`;

export interface FeedBus {
  degraded(): boolean;
  publish(runId: string, slotId: string, events: FeedEvent[]): Promise<void>;
  subscribe(channel: string, cb: (e: FeedEvent) => void): Promise<() => void>;
  replay(runId: string, afterSeq: number): Promise<FeedEvent[]>;
  drain(runId: string): Promise<number>;
  stop(): Promise<void>;
}

const encode = (e: FeedEvent) => JSON.stringify({ run_id: e.run_id, seq: e.seq, utc: e.utc, source: e.source, stream: e.stream, line: e.line, meta: e.meta ?? null });
const decode = (s: string): FeedEvent => JSON.parse(s);

export function createFeedBus(opts: { store: Store; client?: RedisLike | null; flushMs?: number; batch?: number }): FeedBus {
  const client = opts.client ?? null;
  const degraded = () => client === null;
  const archive = async (events: FeedEvent[]) => { const first = events[0]; if (first !== undefined) opts.store.appendEvents(first.run_id, events); };
  return {
    degraded,
    async publish(runId: string, slotId: string, events: FeedEvent[]): Promise<void> {
      if (degraded()) { await archive(events); return; }
      for (const e of events) {
        await client!.xAdd(streamKey(runId), `${e.seq}`, { payload: encode(e) });
        await client!.publish(slotChannel(slotId), encode(e));
        await client!.publish(runChannel(runId), encode(e));
      }
      // Auto-drain: the SQLite archive stays current for every published batch,
      // so feed history survives a Dragonfly loss for dispatch AND bridge runs.
      await this.drain(runId);
    },
    subscribe: async (channel, cb) => {
      if (degraded()) return () => {};
      await client!.pSubscribe(channel, (_ch, msg) => cb(decode(msg)));
      return async () => { /* connection-scoped; stop() tears down */ };
    },
    replay: async (runId, afterSeq) => {
      const archived = opts.store.replayEvents(runId, afterSeq);
      if (degraded()) return archived;
      const raw = (await client!.xRead({ [streamKey(runId)]: "0" })) as Record<string, [string, Record<string, string>][]> | undefined;
      const entries = raw?.[streamKey(runId)] ?? [];
      const live: FeedEvent[] = [];
      for (const [, fields] of entries) {
        const payload = fields.payload;
        if (payload === undefined) continue;
        const e = decode(payload);
        if (e.seq > afterSeq) live.push(e);
      }
      const bySeq = new Map<number, FeedEvent>();
      for (const e of archived) bySeq.set(e.seq, e);
      for (const e of live) bySeq.set(e.seq, e);
      return [...bySeq.values()].sort((a, b) => a.seq - b.seq);
    },
    drain: async (runId) => {
      if (degraded()) return 0;
      const raw = (await client!.xRead({ [streamKey(runId)]: "0" })) as Record<string, [string, Record<string, string>][]> | undefined;
      const entries = raw?.[streamKey(runId)] ?? [];
      const evs: FeedEvent[] = [];
      for (const [, fields] of entries) { const payload = fields.payload; if (payload !== undefined) evs.push(decode(payload)); }
      if (evs.length) await archive(evs);
      // drain moves the feed from live to archive: empty the stream once archived.
      await client!.xTrim(streamKey(runId), { MAXLEN: 0 });
      return evs.length;
    },
    stop: async () => { if (!degraded()) await client!.quit(); },
  };
}