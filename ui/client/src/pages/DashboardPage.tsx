import { useEffect, useState } from "react";
import { getHealth, listJobs } from "../api/client";
import type { HealthDTO, JobDTO, ManifestCommandDTO } from "../api/client";

const STATUS_COLOR: Record<string, string> = {
  queued: "bg-slate-700",
  running: "bg-blue-600",
  found: "bg-emerald-600",
  "not-found": "bg-amber-600",
  failed: "bg-red-600",
  cancelled: "bg-slate-500",
  interrupted: "bg-slate-500",
};

function StatusBadge({ status }: { status: string }) {
  return (
    <span className={`px-1.5 py-0.5 text-xs rounded ${STATUS_COLOR[status] ?? "bg-slate-700"}`}>{status}</span>
  );
}

function formatUptime(ms: number): string {
  const s = Math.floor(ms / 1000);
  const h = Math.floor(s / 3600);
  const m = Math.floor((s % 3600) / 60);
  if (h > 0) return `${h}h ${m}m`;
  if (m > 0) return `${m}m ${s % 60}s`;
  return `${s}s`;
}

/**
 * Operator dashboard: session info, active jobs (auto-refresh 5s while the
 * page is visible — no SSE here; the Jobs view owns SSE), recent terminal
 * results, and manifest-driven command launcher links.
 */
export function DashboardPage({
  commands,
  onOpenCommand,
  onOpenJob,
}: {
  commands: ManifestCommandDTO[];
  onOpenCommand: (id: string) => void;
  onOpenJob: (jobId: string) => void;
}) {
  const [health, setHealth] = useState<HealthDTO | null>(null);
  const [jobs, setJobs] = useState<JobDTO[]>([]);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    let cancelled = false;
    getHealth()
      .then((h) => { if (!cancelled) setHealth(h); })
      .catch((e) => { if (!cancelled) setError(e instanceof Error ? e.message : String(e)); });
    return () => { cancelled = true; };
  }, []);

  useEffect(() => {
    let cancelled = false;
    let timer: ReturnType<typeof setInterval> | null = null;
    const load = () => {
      listJobs()
        .then(({ jobs: list }) => { if (!cancelled) setJobs(list); })
        .catch((e) => { if (!cancelled) setError(e instanceof Error ? e.message : String(e)); });
    };
    const stop = () => { if (timer !== null) { clearInterval(timer); timer = null; } };
    const start = () => { if (timer === null && !document.hidden) timer = setInterval(load, 5000); };
    const onVisibility = () => { stop(); start(); };
    load();
    start();
    document.addEventListener("visibilitychange", onVisibility);
    return () => { cancelled = true; stop(); document.removeEventListener("visibilitychange", onVisibility); };
  }, []);

  const active = jobs.filter((j) => j.status === "queued" || j.status === "running");
  const recent = jobs
    .filter((j) => j.status !== "queued" && j.status !== "running")
    .sort((a, b) => b.updatedAt.localeCompare(a.updatedAt))
    .slice(0, 5);

  return (
    <div className="space-y-6 p-4">
      {error !== null && <div className="text-sm text-red-400">{error}</div>}

      <section className="space-y-1">
        <h2 className="text-lg font-semibold">Session</h2>
        {health === null ? (
          <div className="text-sm text-slate-400">loading session info…</div>
        ) : (
          <div className="text-sm font-mono space-y-0.5">
            <div>session dir: {health.sessionDir}</div>
            <div>version: {health.version}</div>
            <div>uptime: {formatUptime(health.uptimeMs)}</div>
          </div>
        )}
      </section>

      <section className="space-y-2">
        <h2 className="text-lg font-semibold">Active jobs</h2>
        {active.length === 0 ? (
          <div className="text-sm text-slate-400">no active jobs</div>
        ) : (
          <ul className="space-y-1">
            {active.map((j) => (
              <li key={j.jobId} className="flex items-center gap-2 px-2 py-1 border border-neutral-800 rounded">
                <span className="text-sm font-mono">{j.capability}</span>
                <StatusBadge status={j.status} />
                <span className="text-xs text-slate-400">{j.createdAt}</span>
              </li>
            ))}
          </ul>
        )}
      </section>

      <section className="space-y-2">
        <h2 className="text-lg font-semibold">Recent results</h2>
        {recent.length === 0 ? (
          <div className="text-sm text-slate-400">no completed jobs yet</div>
        ) : (
          <ul className="space-y-1">
            {recent.map((j) => (
              <li key={j.jobId}>
                <button
                  className="w-full text-left px-2 py-1 rounded border border-neutral-800 hover:bg-neutral-900 flex items-center gap-2"
                  onClick={() => onOpenJob(j.jobId)}
                >
                  <span className="text-sm font-mono">{j.capability}</span>
                  <StatusBadge status={j.status} />
                  <span className="text-xs text-slate-400">{j.updatedAt}</span>
                  {j.error !== undefined && (
                    <span className="text-xs text-red-400 truncate max-w-xs">{j.error}</span>
                  )}
                </button>
              </li>
            ))}
          </ul>
        )}
      </section>

      <section className="space-y-2">
        <h2 className="text-lg font-semibold">Commands</h2>
        {commands.length === 0 ? (
          <div className="text-sm text-slate-400">manifest unavailable</div>
        ) : (
          <div className="flex flex-wrap gap-2">
            {commands.map((c) => (
              <button
                key={c.id}
                className="px-3 py-1 text-sm rounded border border-neutral-700 hover:bg-neutral-800"
                onClick={() => onOpenCommand(c.id)}
              >
                {c.label}
              </button>
            ))}
          </div>
        )}
      </section>
    </div>
  );
}
