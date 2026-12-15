import { useCallback, useEffect, useState } from "react";
import { getJob, startJob } from "../api/client";
import type { JobDTO } from "../api/client";
import { useJobEvents } from "../api/sse";
import { FormShell } from "../components/FormShell";
import { JobProgress } from "../components/JobProgress";
import { OutputDirBrowser } from "../components/OutputDirBrowser";
import { STATUS_COLOR } from "../components/status-color";

function Launcher({ onStarted }: { onStarted: (job: JobDTO) => void }) {
  // The image is a SERVER-SIDE path only — GB-scale, never uploaded (the M1
  // upload endpoint caps at 50 MiB and is not the way).
  const [image, setImage] = useState("");
  const [outputDir, setOutputDir] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const canSubmit = image.trim().length > 0;

  const submit = async () => {
    setBusy(true);
    setError(null);
    try {
      const { job } = await startJob("forensics", {
        image: image.trim(),
        ...(outputDir.trim().length > 0 ? { outputDir: outputDir.trim() } : {}),
      });
      onStarted(job);
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e));
    } finally {
      setBusy(false);
    }
  };

  return (
    <FormShell
      title="New forensics carve"
      error={error}
      submitLabel={busy ? "starting…" : "start job"}
      onSubmit={() => void submit()}
    >
      <div className="space-y-1">
        <div className="text-sm text-slate-400">disk image / file to carve:</div>
        <input
          className="w-full bg-neutral-900 border border-neutral-700 rounded px-2 py-1 text-sm font-mono"
          placeholder="/path/to/disk-image.img"
          value={image}
          onChange={(e) => setImage(e.target.value)}
        />
        <div className="text-xs text-slate-400">
          server-side path only (under the server's allowed roots) — GB-scale, never uploaded; must resolve within the allowed roots
        </div>
      </div>
      <div className="space-y-1">
        <div className="text-sm text-slate-400">output directory:</div>
        <input
          className="w-full bg-neutral-900 border border-neutral-700 rounded px-2 py-1 text-sm font-mono"
          placeholder="blank = server default <sessionDir>/ui/forensics-output"
          value={outputDir}
          onChange={(e) => setOutputDir(e.target.value)}
        />
        <div className="text-xs text-amber-500">
          ⚠ carved fragments — including bare-secret plaintext mnemonic/key files — are written
          into the output directory (default: under the gitignored session dir) — secure or wipe after use
        </div>
      </div>
      {!canSubmit && <div className="text-xs text-slate-400">the image path is required</div>}
    </FormShell>
  );
}

function Detail({ jobId, onDone }: { jobId: string; onDone: (job: JobDTO) => void }) {
  const live = useJobEvents(jobId, useCallback(onDone, [onDone]));
  const [job, setJob] = useState<JobDTO | null>(null);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    let cancelled = false;
    void getJob(jobId)
      .then(({ job: rec }) => { if (!cancelled) setJob(rec); })
      .catch((e) => setError(e instanceof Error ? e.message : String(e)));
    return () => { cancelled = true; };
  }, [jobId, live.status]);

  const status = live.status ?? job?.status ?? "queued";
  const isRunning = status === "queued" || status === "running";

  // NO cancel button: runForensics/carveWalletsFromImage take no shouldCancel
  // (see adapters/forensics.ts) — the carve runs to completion once started.
  // No vault reveal either: the carved secrets are bare FILES in outputDir
  // (secrets-on-disk convention), browsed below — not vault entries.

  const result = live.result ?? job?.result;

  if (job === null && live.status === undefined) {
    return <div className="text-sm text-slate-400">loading job…</div>;
  }

  return (
    <section className="space-y-3 border border-neutral-700 rounded p-3">
      <div className="flex items-center gap-2">
        <span className="font-mono text-sm">{job?.capability ?? jobId}</span>
        <span className={`px-2 py-0.5 text-xs rounded ${STATUS_COLOR[status] ?? "bg-slate-700"}`}>{status}</span>
        <span className="text-xs text-slate-400">{live.connected ? "live" : "offline"}</span>
      </div>
      {isRunning && <JobProgress progress={live.progress ?? job?.progress} />}
      {job?.error !== undefined && <div className="text-sm text-red-400 font-mono">{job.error}</div>}
      {error !== null && <div className="text-sm text-red-400">{error}</div>}
      {!isRunning && result !== undefined && (
        <div className="text-sm font-mono space-y-0.5">
          {/* Found-as-success: the carve RAN even at candidateCount 0 — the
              note is the human truth and the count is the detail (raw found
              is plumbing). */}
          {(result.note ?? "") !== "" && <div className="text-emerald-400 break-all">{result.note}</div>}
          {result.candidateCount !== undefined && <div>candidates carved: {result.candidateCount}</div>}
          {/* T3 JSDoc carry-forward — the honest-copy contract of the count: */}
          <div className="text-xs text-slate-400">
            candidateCount covers structural wallet fragments only — plaintext mnemonic/key
            carves appear as files in the output directory
          </div>
          {result.outputDir !== undefined && <div className="text-slate-400 break-all">outputDir: {result.outputDir}</div>}
        </div>
      )}
      {result?.outputDir !== undefined && !isRunning && <OutputDirBrowser dir={result.outputDir} />}
    </section>
  );
}

/**
 * Forensics page: launcher (server-side image path — GB-scale, never uploaded;
 * outputDir blank = the server default under the gitignored
 * <sessionDir>/ui/forensics-output, with the ⚠ secrets-on-disk convention
 * warning) starting a forensics job, then the M1 job-detail pattern — SSE
 * live status, NO cancel (the carver has no cancel seam), and on terminal
 * status the note + candidateCount WITH the honest copy (structural fragments
 * only — plaintext carves land as files) + a file browser over outputDir
 * (GET /api/fs listing, GET /api/fs/file masked content view with a reveal
 * toggle — OutputDirBrowser). The job carries NO vault secrets: carved secrets
 * are bare files in outputDir by design.
 */
export function ForensicsPage() {
  const [jobs, setJobs] = useState<JobDTO[]>([]);
  const [selected, setSelected] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);

  // The done event carries the final server record — merge it in place so the
  // local list stays forensics-only (no jobs from other views).
  const onDone = useCallback((job: JobDTO) => {
    setJobs((js) => js.map((j) => (j.jobId === job.jobId ? job : j)));
  }, []);

  return (
    <div className="grid grid-cols-1 lg:grid-cols-2 gap-6 p-4">
      <div className="space-y-6">
        <Launcher onStarted={(job) => { setJobs((js) => [job, ...js]); setSelected(job.jobId); }} />
        <section className="space-y-2">
          <h2 className="text-lg font-semibold">Forensics jobs</h2>
          {error !== null && <div className="text-sm text-red-400">{error}</div>}
          {jobs.length === 0 && <div className="text-sm text-slate-400">no forensics jobs started yet</div>}
          <ul className="space-y-1">
            {jobs.map((j) => (
              <li key={j.jobId}>
                <button
                  className={`w-full text-left px-2 py-1 rounded border ${selected === j.jobId ? "border-emerald-600 bg-neutral-900" : "border-neutral-800 hover:bg-neutral-900"}`}
                  onClick={() => setSelected(j.jobId)}
                >
                  <span className="text-sm font-mono">{j.jobId.slice(0, 8)}</span>{" "}
                  <span className={`px-1.5 py-0.5 text-xs rounded ${STATUS_COLOR[j.status] ?? "bg-slate-700"}`}>{j.status}</span>
                  <span className="text-xs text-slate-400 ml-2">{j.createdAt}</span>
                </button>
              </li>
            ))}
          </ul>
        </section>
      </div>
      <div>
        {selected === null ? (
          <div className="text-sm text-slate-400">start a job or select one to view details</div>
        ) : (
          <Detail jobId={selected} onDone={onDone} />
        )}
      </div>
    </div>
  );
}
