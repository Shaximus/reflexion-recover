import { randomUUID } from "node:crypto";
import type { FeedEvent, Run, RunKind, TaskDef } from "./types.js";
import type { Store } from "./store.js";
import type { FeedBus } from "./feedbus.js";

export interface StepResult { code: number; out: string; err: string; }
export interface Executor { runStep(cmd: string, timeoutS: number): Promise<StepResult>; }

export function interpolate(cmd: string, params: Record<string, string>): string {
  return cmd.replace(/\{\{(\w+)\}\}/g, (_m, name: string) => {
    const value = params[name];
    if (value === undefined) throw new Error(`missing param: ${name}`);
    return value;
  });
}

export async function dispatch(store: Store, bus: FeedBus, args: { slotId: string; task: TaskDef; taskId: string | null; kind: RunKind; resumeOf?: string | null; params: Record<string, string>; executor: Executor; source?: string }): Promise<Run> {
  const source = args.source ?? "dispatcher";
  const run: Run = { id: randomUUID(), slot_id: args.slotId, task_id: args.taskId, kind: args.kind, status: "running", started_at: new Date().toISOString(), ended_at: null, resume_of: args.resumeOf ?? null, label: null, params: args.params };
  store.insertRun(run);
  const emit = async (stream: FeedEvent["stream"], line: string): Promise<void> => {
    const ev: FeedEvent = { run_id: run.id, seq: store.nextSeq(run.id), utc: new Date().toISOString(), source, stream, line, meta: null };
    store.appendEvents(run.id, [ev]);
    await bus.publish(run.id, run.slot_id, [ev]);
  };
  await emit("status", "run started");
  let failed = false;
  for (const step of args.task.steps) {
    const cmd = interpolate(step.cmd, args.params);
    const res = await args.executor.runStep(cmd, step.timeout_s ?? 60);
    for (const l of res.out.split("\n")) if (l.length) await emit("stdout", l);
    for (const l of res.err.split("\n")) if (l.length) await emit("stderr", l);
    if (res.code !== 0) { await emit("status", `step failed: ${step.label} (exit ${res.code})`); failed = true; break; }
  }
  await emit("status", failed ? "run failed" : "run completed");
  store.updateRun(run.id, { status: failed ? "failed" : "completed", ended_at: new Date().toISOString() });
  await bus.drain(run.id);
  return store.getRun(run.id)!;
}

export async function resume(store: Store, bus: FeedBus, slotId: string, executor: Executor): Promise<Run> {
  const last = store.lastRunForSlot(slotId);
  if (last === undefined) throw new Error(`nothing to resume for slot ${slotId}`);
  if (last.task_id === null) throw new Error(`last run of slot ${slotId} has no task to resume`);
  const tasks = store.listTasks(slotId);
  const task = tasks.find((t) => t.id === last.task_id);
  if (task === undefined) throw new Error(`task ${last.task_id} missing`);
  return dispatch(store, bus, { slotId, task: task.definition, taskId: task.id, kind: "dispatch", resumeOf: last.id, params: last.params ?? {}, executor, source: "resume" });
}