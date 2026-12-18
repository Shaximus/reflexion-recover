import { randomUUID } from "node:crypto";
import type { FeedEvent, FeedStream } from "./types.js";
import type { Store } from "./store.js";
import type { FeedBus } from "./feedbus.js";

export interface BridgeReport { slot_id: string; run_label: string; source_agent: string; stream: FeedStream; lines: string[]; meta?: Record<string, unknown>; event_ids?: string[]; }

export async function ingestReport(store: Store, bus: FeedBus, report: BridgeReport): Promise<{ run_id: string; appended: number; skipped: number }> {
  let run = store.runByLabel(report.slot_id, report.run_label);
  if (run === undefined) {
    run = { id: randomUUID(), slot_id: report.slot_id, task_id: null, kind: "bridge", status: "running", started_at: new Date().toISOString(), ended_at: null, resume_of: null, label: report.run_label, params: null };
    store.insertRun(run);
  }
  let appended = 0;
  let skipped = 0;
  for (let i = 0; i < report.lines.length; i++) {
    const line = report.lines[i];
    if (line === undefined) continue;
    const eventId = report.event_ids?.[i] ?? null;
    if (eventId !== null && store.hasEventId(run.id, eventId)) { skipped++; continue; }
    const meta = { ...(report.meta ?? {}), source_agent: report.source_agent, ...(eventId !== null ? { event_id: eventId } : {}) };
    const ev: FeedEvent = { run_id: run.id, seq: store.nextSeq(run.id), utc: new Date().toISOString(), source: report.source_agent, stream: report.stream, line, meta };
    store.appendEvents(run.id, [ev]);
    await bus.publish(run.id, report.slot_id, [ev]);
    appended++;
  }
  return { run_id: run.id, appended, skipped };
}