// Network X-Ray per-workflow page (blueprint v3 X9): tool checklist, auto-generated
// param form, run dispatch, live SSE stream of step output, evidence browser.

import { useEffect, useRef, useState } from "react";

interface ParamSpec { id: string; label: string; type: string; required: boolean; default?: unknown; hint?: string; enum?: string[]; }
interface ToolStatus { bin: string; pkg: string; found: boolean; version: string | null; optional: boolean; installHint: string; }
interface Detail {
  workflow: { id: string; name: string; description: string; params: ParamSpec[] };
  tools: ToolStatus[];
  missingRequired: string[];
}
interface EvidenceFile { name: string; size: number; }

export function XRayWorkflowPage({ workflowId, onBack }: { workflowId: string; onBack: () => void }) {
  const [detail, setDetail] = useState<Detail | null>(null);
  const [params, setParams] = useState<Record<string, string>>({});
  const [jobId, setJobId] = useState<string | null>(null);
  const [lines, setLines] = useState<string[]>([]);
  const [jobStatus, setJobStatus] = useState<string | null>(null);
  const [evidence, setEvidence] = useState<{ runId: string; files: EvidenceFile[] } | null>(null);
  const [error, setError] = useState<string | null>(null);
  const esRef = useRef<EventSource | null>(null);

  useEffect(() => {
    fetch(`/api/xray/workflows/${workflowId}`)
      .then((r) => { if (!r.ok) throw new Error(`workflow ${workflowId}: ${r.status}`); return r.json(); })
      .then((d: Detail) => {
        setDetail(d);
        const defaults: Record<string, string> = {};
        for (const p of d.workflow.params) defaults[p.id] = p.default === undefined ? "" : String(p.default);
        setParams(defaults);
      })
      .catch((e: unknown) => setError(e instanceof Error ? e.message : String(e)));
    return () => { esRef.current?.close(); };
  }, [workflowId]);

  const run = async (): Promise<void> => {
    setLines([]); setJobStatus(null); setEvidence(null); setError(null);
    try {
      const res = await fetch("/api/xray/run", {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ workflow: workflowId, params }),
      });
      if (!res.ok) throw new Error(`run dispatch failed: ${res.status}`);
      const body = await res.json() as { job: { jobId: string } };
      setJobId(body.job.jobId);
      const es = new EventSource(`/api/jobs/${body.job.jobId}/events`);
      esRef.current = es;
      es.addEventListener("xray", (ev: MessageEvent) => {
        const d = JSON.parse(ev.data) as { step: string; stream: string; chunk: string };
        if (d.step === "done") {
          const meta = JSON.parse(d.chunk) as { runId: string; status: string };
          fetch(`/api/xray/evidence/${meta.runId}`)
            .then((r) => (r.ok ? r.json() : null))
            .then((e: { runId: string; files: EvidenceFile[] } | null) => { if (e !== null) setEvidence(e); })
            .catch(() => undefined);
        } else {
          setLines((prev) => [...prev, `${d.step}: ${d.chunk}`]);
        }
      });
      es.addEventListener("done", (ev: MessageEvent) => {
        const d = JSON.parse(ev.data) as { status: string };
        setJobStatus(d.status);
        es.close();
      });
      es.addEventListener("error", () => { /* reconnect handled by EventSource */ });
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e));
    }
  };

  if (detail === null) {
    return <div className="p-4 text-sm text-neutral-400">{error ?? `loading ${workflowId}…`}</div>;
  }

  return (
    <div className="p-4 space-y-4">
      <button onClick={onBack} className="text-xs text-blue-400 hover:underline">← back to Network X-Ray</button>
      <h1 className="text-lg font-semibold">{detail.workflow.name}</h1>
      <p className="text-sm text-neutral-400">{detail.workflow.description}</p>
      <section>
        <h2 className="text-sm font-medium text-neutral-300 mb-1">Tools</h2>
        <ul className="text-xs space-y-1">
          {detail.tools.map((t) => (
            <li key={t.bin} className={t.found ? "text-green-400" : t.optional ? "text-yellow-400" : "text-red-400"}>
              {t.found ? "✓" : "✗"} {t.bin}{t.found ? ` (${t.version ?? "?"})` : ` — ${t.installHint}`}{t.optional ? " [optional]" : ""}
            </li>
          ))}
        </ul>
      </section>
      <section>
        <h2 className="text-sm font-medium text-neutral-300 mb-1">Parameters</h2>
        {detail.workflow.params.length === 0 && <p className="text-xs text-neutral-500">none</p>}
        <div className="grid grid-cols-1 md:grid-cols-2 gap-2">
          {detail.workflow.params.map((p) => (
            <label key={p.id} className="text-xs space-y-1">
              <span className="text-neutral-300">{p.label}{p.required ? " *" : ""}{p.hint !== undefined ? ` (${p.hint})` : ""}</span>
              {p.type === "enum" && p.enum !== undefined ? (
                <select className="w-full bg-neutral-900 border border-neutral-700 rounded p-1"
                  value={params[p.id] ?? ""} onChange={(e) => setParams((prev) => ({ ...prev, [p.id]: e.target.value }))}>
                  {p.enum.map((v) => <option key={v} value={v}>{v}</option>)}
                </select>
              ) : p.type === "boolean" ? (
                <select className="w-full bg-neutral-900 border border-neutral-700 rounded p-1"
                  value={params[p.id] ?? ""} onChange={(e) => setParams((prev) => ({ ...prev, [p.id]: e.target.value }))}>
                  <option value="">(unset)</option><option value="true">true</option><option value="false">false</option>
                </select>
              ) : (
                <input className="w-full bg-neutral-900 border border-neutral-700 rounded p-1" type={p.type === "number" ? "number" : "text"}
                  value={params[p.id] ?? ""} onChange={(e) => setParams((prev) => ({ ...prev, [p.id]: e.target.value }))} />
              )}
            </label>
          ))}
        </div>
      </section>
      <div className="flex items-center gap-3">
        <button onClick={() => void run()} disabled={detail.missingRequired.length > 0}
          className="px-3 py-1 rounded bg-blue-600 text-sm disabled:bg-neutral-700 disabled:text-neutral-400">
          Run
        </button>
        {jobId !== null && <span className="text-xs font-mono text-neutral-400">job {jobId.slice(0, 8)} — {jobStatus ?? "running"}</span>}
      </div>
      {detail.missingRequired.length > 0 && (
        <p className="text-xs text-amber-400">missing required tools: {detail.missingRequired.join(", ")} — install them or the run will abort</p>
      )}
      <section>
        <h2 className="text-sm font-medium text-neutral-300 mb-1">Live output</h2>
        <pre className="text-xs bg-neutral-900 border border-neutral-800 rounded p-2 max-h-72 overflow-auto whitespace-pre-wrap">
          {lines.length === 0 ? "(no output yet)" : lines.join("\n")}
        </pre>
      </section>
      {evidence !== null && (
        <section>
          <h2 className="text-sm font-medium text-neutral-300 mb-1">Evidence ({evidence.runId.slice(0, 8)})</h2>
          <ul className="text-xs space-y-1">
            {evidence.files.map((f) => (
              <li key={f.name}>
                <a className="text-blue-400 hover:underline" href={`/api/xray/evidence/${evidence.runId}/${f.name}`} target="_blank" rel="noreferrer">
                  {f.name}
                </a> <span className="text-neutral-500">({f.size} B)</span>
              </li>
            ))}
          </ul>
        </section>
      )}
    </div>
  );
}