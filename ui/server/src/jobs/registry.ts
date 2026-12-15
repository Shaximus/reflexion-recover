import { mkdirSync, readFileSync, renameSync, readdirSync, writeFileSync, existsSync } from "node:fs";
import { dirname, join } from "node:path";
import type { JobRecord } from "../types.js";

const SECRET_KEY = /passphrase|password|mnemonic|secret|phrase|privkey|privatekey|seed/i;

export function maskParams(params: Record<string, unknown>): Record<string, unknown> {
  const out: Record<string, unknown> = {};
  for (const [k, v] of Object.entries(params)) {
    if (SECRET_KEY.test(k) && typeof v === "string") out[k] = "***";
    else if (SECRET_KEY.test(k) && Array.isArray(v)) out[k] = v.map(() => "***");
    else if (v !== null && typeof v === "object" && !Array.isArray(v)) out[k] = maskParams(v as Record<string, unknown>);
    else if (Array.isArray(v)) out[k] = v.map((el) => (el !== null && typeof el === "object" ? maskParams(el as Record<string, unknown>) : el));
    else out[k] = v;
  }
  return out;
}

export class JobRegistry {
  private readonly dir: string;
  constructor(sessionDir: string) {
    this.dir = join(sessionDir, "ui", "jobs");
    mkdirSync(this.dir, { recursive: true, mode: 0o700 });
  }
  private file(jobId: string): string { return join(this.dir, `${jobId}.json`); }
  create(jobId: string, capability: string, params: Record<string, unknown>): JobRecord {
    const now = new Date().toISOString();
    const rec: JobRecord = {
      jobId, capability, status: "queued", params: maskParams(params),
      createdAt: now, updatedAt: now, secretAvailable: false,
    };
    this.write(rec);
    return rec;
  }
  transition(jobId: string, patch: Partial<JobRecord>): JobRecord {
    const cur = this.get(jobId);
    if (cur === null) throw new Error(`ui: unknown job ${jobId}`);
    const next: JobRecord = { ...cur, ...patch, jobId: cur.jobId, capability: cur.capability, createdAt: cur.createdAt, updatedAt: new Date().toISOString() };
    this.write(next);
    return next;
  }
  get(jobId: string): JobRecord | null {
    const f = this.file(jobId);
    if (!existsSync(f)) return null;
    return JSON.parse(readFileSync(f, "utf8")) as JobRecord;
  }
  list(): JobRecord[] {
    return readdirSync(this.dir)
      .filter((f) => f.endsWith(".json"))
      .map((f) => JSON.parse(readFileSync(join(this.dir, f), "utf8")) as JobRecord)
      .sort((a, b) => b.createdAt.localeCompare(a.createdAt));
  }
  markInterruptedOnBoot(): void {
    for (const rec of this.list()) {
      if (rec.status === "queued" || rec.status === "running") {
        this.transition(rec.jobId, { status: "interrupted", error: "server restarted" });
      }
    }
  }
  private write(rec: JobRecord): void {
    const f = this.file(rec.jobId);
    // The dir can be shredded mid-run by a self-wipe (the registry lives
    // INSIDE the session dir), so recreate it on every write.
    mkdirSync(dirname(f), { recursive: true, mode: 0o700 });
    const tmp = `${f}.tmp`;
    writeFileSync(tmp, JSON.stringify(rec, null, 2) + "\n", { mode: 0o600 });
    renameSync(tmp, f);
  }
}
