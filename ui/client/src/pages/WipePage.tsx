import { useCallback, useEffect, useRef, useState } from "react";
import { getHealth, getJob, postWipePreview, startJob } from "../api/client";
import type { JobDTO, WipeManifestDTO, WipeResultDTO } from "../api/client";
import { useJobEvents } from "../api/sse";
import { JobProgress } from "../components/JobProgress";
import { STATUS_COLOR } from "../components/status-color";

function humanBytes(n: number): string {
  const units = ["B", "KB", "MB", "GB", "TB"];
  let v = n;
  let i = 0;
  while (v >= 1024 && i < units.length - 1) { v /= 1024; i += 1; }
  return `${i === 0 ? v : v.toFixed(1)} ${units[i] ?? ""}`.trim();
}

const TERMINAL_STATUSES = ["found", "failed", "cancelled"];

/**
 * Persistent record of the most recent terminal wipe job, kept across the
 * re-run reset so the operator is not punished with amnesia: the note/error
 * and a snapshot of the pre-wipe manifest survive jobId being cleared.
 */
interface LastWipeRecord {
  jobId: string;
  status: string;
  note?: string;
  error?: string;
  manifest: WipeManifestDTO | null;
}

/**
 * Terminal wipe-job panel. The wipe adapter reports found-as-success: a
 * completed wipe has status "found" with summary { found: true, note:
 * "wiped <N> files (<M> bytes)" }. The note is the human truth and is what
 * gets rendered — the raw found boolean is engine plumbing and never shown.
 * runWipe has no cancel support, so no cancel button ships here.
 * On terminal status the record is handed to the parent (onTerminal), which
 * resets the page for a re-run; this panel then unmounts.
 */
function WipeJobPanel({ jobId, onTerminal }: { jobId: string; onTerminal: (rec: JobDTO) => void }) {
  const live = useJobEvents(jobId);
  const [job, setJob] = useState<JobDTO | null>(null);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    let cancelled = false;
    void getJob(jobId)
      .then(({ job: rec }) => {
        if (cancelled) return;
        setJob(rec);
        if (TERMINAL_STATUSES.includes(rec.status)) onTerminal(rec);
      })
      .catch((e) => { if (!cancelled) setError(e instanceof Error ? e.message : String(e)); });
    return () => { cancelled = true; };
  }, [jobId, live.status, onTerminal]);

  const status = live.status ?? job?.status ?? "queued";
  const isRunning = status === "queued" || status === "running";
  const result = live.result ?? job?.result;

  return (
    <section className="space-y-3 border border-neutral-700 rounded p-3">
      <div className="flex items-center gap-2">
        <span className="font-mono text-sm">wipe job</span>
        <span className={`px-2 py-0.5 text-xs rounded ${STATUS_COLOR[status] ?? "bg-slate-700"}`}>{status}</span>
        <span className="text-xs text-slate-400 font-mono">{jobId.slice(0, 8)}</span>
        <span className="text-xs text-slate-400">{live.connected ? "live" : "offline"}</span>
      </div>
      {isRunning && <JobProgress progress={live.progress ?? job?.progress} />}
      {job?.error !== undefined && <div className="text-sm text-red-400 font-mono">{job.error}</div>}
      {error !== null && <div className="text-sm text-red-400">{error}</div>}
      {!isRunning && result?.note !== undefined && (
        <div className="text-sm text-emerald-400 font-mono">{result.note}</div>
      )}
    </section>
  );
}

/**
 * Wipe page: secure-wipe of a session directory. sessionDir is prefilled from
 * /api/health and the page always shows WHICH directory is targeted. Preview
 * (POST /api/sync/wipe-preview) renders the manifest with a dry-run badge and
 * warning styling; the real wipe needs a double-confirm checkbox, then runs
 * as a wipe job (SSE progress, no cancel).
 *
 * Re-run reset: when the job reaches a terminal status (found/failed/
 * cancelled) the page clears jobId, preview and understood so the action
 * block (checkbox + wipe-for-real) is available again for a new preview +
 * wipe. Amnesia is prevented by a `lastResult` snapshot: the terminal job's
 * note/error plus a copy of the pre-wipe manifest (from the still-mounted
 * preview at terminal time) are moved into state that survives the reset and
 * render as a static "last wipe" card below the form.
 */
export function WipePage() {
  const [sessionDir, setSessionDir] = useState("");
  const [defaultDir, setDefaultDir] = useState<string | null>(null);
  const [busyPreview, setBusyPreview] = useState(false);
  const [preview, setPreview] = useState<WipeResultDTO | null>(null);
  const [understood, setUnderstood] = useState(false);
  const [busyStart, setBusyStart] = useState(false);
  const [jobId, setJobId] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [lastResult, setLastResult] = useState<LastWipeRecord | null>(null);

  // Mirrors the preview so the terminal handler can snapshot the manifest
  // without re-creating onTerminal on every preview change.
  const previewRef = useRef<WipeResultDTO | null>(null);
  useEffect(() => { previewRef.current = preview; }, [preview]);

  const handleTerminal = useCallback((rec: JobDTO) => {
    setLastResult({
      jobId: rec.jobId,
      status: rec.status,
      note: rec.result?.note,
      error: rec.error,
      manifest: previewRef.current?.manifest ?? null,
    });
    setJobId(null);
    setPreview(null);
    setUnderstood(false);
  }, []);

  useEffect(() => {
    let cancelled = false;
    getHealth()
      .then((h) => { if (!cancelled) { setDefaultDir(h.sessionDir); setSessionDir(h.sessionDir); } })
      .catch(() => { /* health unavailable: operator types the path manually */ });
    return () => { cancelled = true; };
  }, []);

  const target = sessionDir.trim();

  const previewWipe = async () => {
    setBusyPreview(true);
    setError(null);
    setPreview(null);
    try {
      const res = await postWipePreview(target.length > 0 ? target : undefined);
      setPreview(res.result);
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e));
    } finally {
      setBusyPreview(false);
    }
  };

  // The preview manifest describes the directory it was generated for: if the
  // operator edits the target afterwards, the stale card must go with it.
  const onDirChange = (value: string) => {
    setSessionDir(value);
    if (preview !== null) {
      setPreview(null);
      setUnderstood(false);
    }
  };

  // The manifest is NOT stale on wipe start — it is the pre-wipe inventory of
  // exactly what got shredded, so it stays on screen through the job's
  // lifecycle (review: terminal state must render summary.note + manifest).
  const startWipe = async () => {
    setBusyStart(true);
    setError(null);
    try {
      const { job } = await startJob("wipe", target.length > 0 ? { sessionDir: target } : {});
      setJobId(job.jobId);
      setUnderstood(false);
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e));
    } finally {
      setBusyStart(false);
    }
  };

  const inputCls = "w-full bg-neutral-900 border border-neutral-700 rounded px-2 py-1 text-sm font-mono";
  return (
    <div className="space-y-6 p-4 max-w-3xl">
      <section className="space-y-3">
        <h2 className="text-lg font-semibold">Secure wipe</h2>
        {/* The target is the whole point of this page — keep it visible. */}
        <div className="text-sm">
          wiping target:{" "}
          <span className="font-mono text-amber-400 break-all">{target.length > 0 ? target : "(server default)"}</span>
        </div>
        {defaultDir !== null && target === defaultDir && (
          <div className="text-xs text-amber-400">
            This is the server&apos;s own session dir — your job history lives inside it; the registry recreates itself after the wipe.
          </div>
        )}
        <div className="space-y-1">
          <input
            className={inputCls}
            placeholder={defaultDir ?? "/path/to/session/dir"}
            value={sessionDir}
            onChange={(e) => onDirChange(e.target.value)}
          />
          {defaultDir !== null && (
            <div className="text-xs text-slate-400">server default: <span className="font-mono">{defaultDir}</span></div>
          )}
        </div>
        {error !== null && <div className="text-sm text-red-400">{error}</div>}
        <button
          className="px-3 py-1 text-sm rounded border border-neutral-700 hover:bg-neutral-800 disabled:opacity-50"
          disabled={busyPreview}
          onClick={() => void previewWipe()}
        >
          {busyPreview ? "previewing…" : "preview"}
        </button>
      </section>

      {preview !== null && (
        <section className="space-y-3 border border-amber-600 rounded p-3">
          <div className="flex flex-wrap items-center gap-2">
            <span className={`px-2 py-0.5 text-xs rounded ${preview.dryRun ? "bg-amber-600" : "bg-slate-700"}`}>
              {preview.dryRun ? "dry run" : "manifest"}
            </span>
            <span className="text-sm">{preview.manifest.files.length} files</span>
            <span className="text-sm text-slate-400">{humanBytes(preview.manifest.totalBytes)}</span>
            <span className="text-xs text-slate-400 font-mono break-all">{preview.manifest.dir}</span>
          </div>
          {preview.error !== undefined && <div className="text-sm text-red-400 font-mono">{preview.error}</div>}
          {jobId === null ? (
            <div className="text-sm font-semibold text-amber-400">
              ⚠ this directory and its contents will be shredded
            </div>
          ) : (
            <div className="text-sm text-slate-400">
              wipe job started below — this manifest is the pre-wipe inventory of the targeted files
            </div>
          )}
          <ul className="max-h-64 overflow-auto border border-neutral-800 rounded bg-neutral-900 divide-y divide-neutral-800">
            {preview.manifest.files.map((f) => (
              <li key={f.relativePath} className="flex items-center justify-between gap-2 px-2 py-1 text-xs font-mono">
                <span className="break-all">{f.relativePath}</span>
                <span className="text-slate-400 shrink-0">{humanBytes(f.size)}</span>
              </li>
            ))}
          </ul>
          {jobId === null && (
            <div className="space-y-2 border-t border-neutral-800 pt-2">
              <label className="flex items-center gap-2 text-sm">
                <input type="checkbox" checked={understood} onChange={(e) => setUnderstood(e.target.checked)} />
                I understand this shreds the session directory
              </label>
              <button
                className="px-3 py-1 text-sm rounded bg-red-700 hover:bg-red-600 disabled:opacity-50"
                disabled={!understood || busyStart}
                onClick={() => void startWipe()}
              >
                {busyStart ? "starting…" : "wipe for real"}
              </button>
            </div>
          )}
        </section>
      )}

      {lastResult !== null && (
        <section className="space-y-3 border border-neutral-700 rounded p-3">
          <div className="flex items-center gap-2">
            <span className="font-mono text-sm">last wipe</span>
            <span className={`px-2 py-0.5 text-xs rounded ${STATUS_COLOR[lastResult.status] ?? "bg-slate-700"}`}>{lastResult.status}</span>
            <span className="text-xs text-slate-400 font-mono">{lastResult.jobId.slice(0, 8)}</span>
          </div>
          {lastResult.error !== undefined && <div className="text-sm text-red-400 font-mono">{lastResult.error}</div>}
          {lastResult.note !== undefined && <div className="text-sm text-emerald-400 font-mono">{lastResult.note}</div>}
          {lastResult.manifest !== null && (
            <div className="space-y-1">
              <div className="text-xs text-slate-400">
                pre-wipe manifest (inventory of what the completed job shredded):{" "}
                <span className="font-mono break-all">{lastResult.manifest.dir}</span>
              </div>
              <ul className="max-h-64 overflow-auto border border-neutral-800 rounded bg-neutral-900 divide-y divide-neutral-800">
                {lastResult.manifest.files.map((f) => (
                  <li key={f.relativePath} className="flex items-center justify-between gap-2 px-2 py-1 text-xs font-mono">
                    <span className="break-all">{f.relativePath}</span>
                    <span className="text-slate-400 shrink-0">{humanBytes(f.size)}</span>
                  </li>
                ))}
              </ul>
            </div>
          )}
        </section>
      )}

      {jobId !== null && <WipeJobPanel jobId={jobId} onTerminal={handleTerminal} />}
    </div>
  );
}
