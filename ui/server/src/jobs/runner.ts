import { randomUUID } from "node:crypto";
import type { JobContext, JobOutcome, JobProgress, JobRecord, JobResultSummary, JobRunner } from "../types.js";
import type { JobRegistry } from "./registry.js";
import type { SseBroadcaster } from "./broadcaster.js";

export class JobService {
  private readonly runners = new Map<string, JobRunner>();
  private readonly cancelers = new Map<string, () => void>();

  constructor(
    private readonly registry: JobRegistry,
    private readonly broadcaster: SseBroadcaster,
    private readonly sessionDir: string,
    private readonly onSecret?: (jobId: string, s: { name: string; value: string }) => void,
    /** Empty (default) means "no restriction" — adapters skip resolveWithinRoots. */
    private readonly allowedRoots: string[] = []
  ) {}

  register(runner: JobRunner): void { this.runners.set(runner.capability, runner); }
  capabilities(): string[] { return [...this.runners.keys()]; }
  get(jobId: string): JobRecord | null { return this.registry.get(jobId); }
  list(): JobRecord[] { return this.registry.list(); }

  cancel(jobId: string): boolean {
    const c = this.cancelers.get(jobId);
    if (c === undefined) return false;
    c();
    return true;
  }

  start(capability: string, params: Record<string, unknown>): JobRecord {
    const runner = this.runners.get(capability);
    if (runner === undefined) throw new Error(`ui: unknown capability "${capability}"`);
    const jobId = randomUUID();
    const record = this.registry.create(jobId, capability, params);
    let cancelled = false;
    this.cancelers.set(jobId, () => { cancelled = true; });

    const ctx: JobContext = {
      jobId,
      sessionDir: this.sessionDir,
      allowedRoots: this.allowedRoots,
      params,
      emitProgress: (p: JobProgress) => {
        this.registry.transition(jobId, { progress: p });
        this.broadcaster.publish(jobId, { event: "progress", data: p });
      },
      emitResult: (s: JobResultSummary) => { this.broadcaster.publish(jobId, { event: "result", data: s }); },
      shouldCancel: () => cancelled,
      signalCancel: () => { cancelled = true; },
    };

    void this.pipeline(runner, jobId, ctx).catch((err: unknown) => {
      // Unanticipated pipeline failure (e.g. registry I/O): force-fail the
      // record so a job can never strand in running or crash the process.
      try {
        this.ensureRecord(jobId, runner.capability);
        this.registry.transition(jobId, {
          status: "failed",
          result: { found: false },
          error: err instanceof Error ? err.message : String(err),
        });
      } catch {
        console.error(`ui: pipeline failure could not be recorded for ${jobId}`);
      }
      this.broadcaster.publish(jobId, { event: "done", data: { jobId, status: "failed" } });
      this.broadcaster.close(jobId);
      this.cancelers.delete(jobId);
    });
    return record;
  }

  /**
   * A self-wipe of the server's own session dir shreds the registry record
   * mid-run (the registry lives INSIDE the session dir). Recreate an empty
   * record if it is missing so the terminal transition can persist; the
   * original params were lost with the shred, hence the empty params.
   */
  private ensureRecord(jobId: string, capability: string): void {
    if (this.registry.get(jobId) === null) this.registry.create(jobId, capability, {});
  }

  private async pipeline(runner: JobRunner, jobId: string, ctx: JobContext): Promise<void> {
    let record = this.registry.transition(jobId, { status: "running" });
    this.broadcaster.publish(jobId, { event: "started", data: { jobId, capability: record.capability } });
    let outcome: JobOutcome;
    try {
      outcome = await runner.run(ctx);
    } catch (err) {
      outcome = { status: "failed", summary: { found: false }, error: err instanceof Error ? err.message : String(err) };
    }
    if (outcome.secret !== undefined) this.onSecret?.(jobId, outcome.secret);
    this.ensureRecord(jobId, runner.capability);
    record = this.registry.transition(jobId, {
      status: outcome.status,
      result: outcome.summary,
      error: outcome.error,
      secretAvailable: outcome.secret !== undefined,
    });
    this.broadcaster.publish(jobId, { event: "done", data: { jobId, status: record.status } });
    this.broadcaster.close(jobId);
    this.cancelers.delete(jobId);
  }
}
