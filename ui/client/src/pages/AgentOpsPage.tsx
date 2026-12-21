import { useEffect, useRef, useState } from "react";
import { authHeaders, withToken } from "../api/client";
import { TerminalPanel } from "../components/TerminalPanel";

interface SlotDTO { id: string; name: string; role: string; kind: string; created_at: string; }
interface RunDTO { id: string; status: string; kind: string; }
interface EventDTO { seq: number; line: string; stream: string; source: string; }
interface SummaryDTO { slot: SlotDTO; lastRun: RunDTO | null; lastEvents: EventDTO[]; degraded: boolean; }

function CardFeed({ runId, initial }: { runId: string | null; initial: string[] }) {
  const [lines, setLines] = useState<string[]>(initial);
  const initialRef = useRef(initial);
  initialRef.current = initial;
  useEffect(() => {
    // seed from the archive once per run; live SSE appends from here on
    setLines(initialRef.current);
    if (runId === null) return;
    const es = new EventSource(withToken(`/api/agent-ops/runs/${runId}/events`));
    es.addEventListener("feed", (e) => {
      const ev = JSON.parse((e as MessageEvent).data) as EventDTO;
      setLines((prev) => [...prev.slice(-99), `${ev.stream}: ${ev.line}`]);
    });
    es.onerror = () => { /* poll fallback covers gaps; keep connection retrying natively */ };
    return () => es.close();
  }, [runId]);
  return (
    <pre className="mt-2 max-h-40 overflow-y-auto bg-neutral-900 p-2 text-[11px] leading-tight text-slate-300 whitespace-pre-wrap">
      {lines.length === 0 ? "— no feed —" : lines.join("\n")}
    </pre>
  );
}

export function AgentOpsPage() {
  const [tab, setTab] = useState<"cards" | "terminal">("cards");
  const [summaries, setSummaries] = useState<SummaryDTO[]>([]);
  const [degraded, setDegraded] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState<string | null>(null);

  const refresh = () => {
    fetch("/api/agent-ops/slots", { headers: authHeaders() })
      .then((r) => r.json())
      .then(async (d: { slots: SlotDTO[]; busDegraded: boolean }) => {
        setDegraded(d.busDegraded);
        const sums = await Promise.all(d.slots.map(async (s) => {
          const r = await fetch(`/api/agent-ops/slots/${s.id}/summary`, { headers: authHeaders() });
          return r.json() as Promise<SummaryDTO>;
        }));
        setSummaries(sums);
        setError(null);
      })
      .catch((e: unknown) => setError(e instanceof Error ? e.message : String(e)));
  };
  useEffect(() => {
    refresh();
    const t = setInterval(refresh, 5000);
    return () => clearInterval(t);
  }, []);

  const resume = async (slotId: string) => {
    setBusy(slotId);
    try {
      await fetch(`/api/agent-ops/slots/${slotId}/resume`, { method: "POST", headers: authHeaders() });
      refresh();
    } finally {
      setBusy(null);
    }
  };

  const statusColor = (s: string | undefined): string =>
    s === "completed" ? "text-emerald-400" : s === "failed" ? "text-red-400" : s === "running" ? "text-amber-400" : "text-slate-500";

  return (
    <div className="p-4">
      <div className="mb-3 flex items-center gap-2">
        <button className={`px-3 py-1 text-sm rounded ${tab === "cards" ? "bg-neutral-800 text-slate-100" : "text-slate-400"}`} onClick={() => setTab("cards")}>Cards</button>
        <button className={`px-3 py-1 text-sm rounded ${tab === "terminal" ? "bg-neutral-800 text-slate-100" : "text-slate-400"}`} onClick={() => setTab("terminal")}>Terminal</button>
        {degraded && <span className="ml-2 text-xs text-amber-400">degraded: Dragonfly unreachable — archive-only feeds</span>}
        {error !== null && <span className="ml-2 text-xs text-red-400">{error}</span>}
      </div>
      {tab === "terminal" ? (
        <TerminalPanel />
      ) : (
        <div className="grid grid-cols-1 gap-3 lg:grid-cols-2 xl:grid-cols-3">
          {summaries.map((s) => (
            <div key={s.slot.id} className="border border-neutral-800 rounded p-3">
              <div className="flex items-center justify-between">
                <div className="font-semibold text-slate-100">{s.slot.name} <span className="text-xs text-slate-500">({s.slot.role})</span></div>
                <span className={`text-xs ${statusColor(s.lastRun?.status)}`}>{s.lastRun?.status ?? "idle"}</span>
              </div>
              <div className="mt-1 text-xs text-slate-500">last run: {s.lastRun?.id.slice(0, 8) ?? "none"}</div>
              <button className="mt-2 px-2 py-1 text-xs rounded bg-neutral-800 text-slate-200 disabled:opacity-40" disabled={busy === s.slot.id} onClick={() => resume(s.slot.id)}>Resume</button>
              <CardFeed runId={s.lastRun?.id ?? null} initial={s.lastEvents.map((e) => `${e.stream}: ${e.line}`)} />
            </div>
          ))}
        </div>
      )}
    </div>
  );
}