// Network X-Ray dashboard (blueprint v3 X9): workflow cards grouped by category
// with tool-status dots, a Full Recon hero card, and a recent xray runs table.
// Clicking a card opens the per-workflow page (param form, live stream, evidence).

import { useCallback, useEffect, useState } from "react";
import { XRayWorkflowPage } from "./XRayWorkflowPage";

interface WorkflowSummary {
  id: string;
  name: string;
  description: string;
  category: string;
  missingRequired: string[];
  tools: { bin: string; found: boolean; optional: boolean }[];
}
interface JobRow { jobId: string; capability: string; status: string; createdAt: string; }

const CATEGORY_ORDER = ["wifi", "ble", "cellular", "middlebox", "correlation"];

function ToolDots({ tools }: { tools: WorkflowSummary["tools"] }) {
  return (
    <span className="inline-flex gap-1">
      {tools.map((t) => (
        <span key={t.bin} title={`${t.bin}: ${t.found ? "present" : "missing"}${t.optional ? " (optional)" : ""}`}
          className={`h-2 w-2 rounded-full ${t.found ? "bg-green-500" : t.optional ? "bg-yellow-500" : "bg-red-500"}`} />
      ))}
    </span>
  );
}

export function XRayPage({ initialWorkflow }: { initialWorkflow?: string }) {
  const [workflows, setWorkflows] = useState<WorkflowSummary[] | null>(null);
  const [jobs, setJobs] = useState<JobRow[]>([]);
  const [selected, setSelected] = useState<string | null>(initialWorkflow ?? null);
  const [error, setError] = useState<string | null>(null);

  const refresh = useCallback(() => {
    fetch("/api/xray/workflows")
      .then((r) => r.json())
      .then((b: { workflows: WorkflowSummary[] }) => setWorkflows(b.workflows))
      .catch((e: unknown) => setError(String(e)));
    fetch("/api/jobs")
      .then((r) => r.json())
      .then((b: { jobs: JobRow[] }) => setJobs(b.jobs.filter((j) => j.capability === "xray").slice(0, 10)))
      .catch(() => undefined);
  }, []);
  useEffect(() => { refresh(); }, [refresh]);

  if (selected !== null) {
    return <XRayWorkflowPage workflowId={selected} onBack={() => { setSelected(null); refresh(); }} />;
  }

  const grouped = CATEGORY_ORDER
    .map((cat) => ({ cat, items: (workflows ?? []).filter((w) => w.category === cat) }))
    .filter((g) => g.items.length > 0);

  return (
    <div className="p-4 space-y-4">
      <div className="flex items-center justify-between">
        <h1 className="text-lg font-semibold">Network X-Ray</h1>
        <span className="text-xs text-neutral-400">passive capture + measurement only</span>
      </div>
      {error !== null && <p className="text-sm text-red-400">{error}</p>}
      {workflows === null && <p className="text-sm text-neutral-400">loading workflows…</p>}
      {grouped.map(({ cat, items }) => (
        <section key={cat}>
          <h2 className="text-sm font-medium text-neutral-300 capitalize mb-2">{cat}</h2>
          <div className="grid grid-cols-1 md:grid-cols-2 xl:grid-cols-3 gap-3">
            {items.map((w) => (
              <button key={w.id} onClick={() => setSelected(w.id)}
                className="text-left border border-neutral-700 rounded p-3 hover:border-neutral-500 bg-neutral-900">
                <div className="flex items-center justify-between gap-2">
                  <span className="font-medium text-sm">{w.name}</span>
                  <ToolDots tools={w.tools} />
                </div>
                <p className="text-xs text-neutral-400 mt-1">{w.description}</p>
                {w.missingRequired.length > 0 && (
                  <p className="text-xs text-amber-400 mt-1">missing: {w.missingRequired.join(", ")}</p>
                )}
              </button>
            ))}
          </div>
        </section>
      ))}
      <section>
        <h2 className="text-sm font-medium text-neutral-300 mb-2">Recent xray runs</h2>
        {jobs.length === 0 ? (
          <p className="text-xs text-neutral-500">no xray runs yet</p>
        ) : (
          <table className="text-xs w-full">
            <thead><tr className="text-neutral-400"><th className="text-left">job</th><th className="text-left">status</th><th className="text-left">created</th></tr></thead>
            <tbody>
              {jobs.map((j) => (
                <tr key={j.jobId} className="border-t border-neutral-800">
                  <td className="py-1 pr-2 font-mono">{j.jobId.slice(0, 8)}</td>
                  <td className="py-1 pr-2">{j.status}</td>
                  <td className="py-1">{j.createdAt}</td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </section>
    </div>
  );
}