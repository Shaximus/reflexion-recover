import { useCallback, useEffect, useState } from "react";
import { startJob } from "../api/client";
import type { JobDTO } from "../api/client";
import { FormShell } from "../components/FormShell";
import { JobDetailPanel } from "../components/JobDetailPanel";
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
        <label htmlFor="fr-image" className="text-sm text-slate-400">disk image / file to carve:</label>
        <input
          id="fr-image"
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
        <label htmlFor="fr-output-dir" className="text-sm text-slate-400">output directory:</label>
        <input
          id="fr-output-dir"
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

/**
 * Forensics page: launcher (server-side image path — GB-scale, never uploaded;
 * outputDir blank = the server default under the gitignored
 * <sessionDir>/ui/forensics-output, with the ⚠ secrets-on-disk convention
 * warning) starting a forensics job, then the shared JobDetailPanel (M4 T3) —
 * SSE live status, NO cancel (the carver has no cancel seam), and on terminal
 * status the note + candidateCount WITH the honest copy (structural fragments
 * only — plaintext carves land as files; panel summary map) + a file browser
 * over outputDir (GET /api/fs listing, GET /api/fs/file masked content view
 * with a reveal toggle — OutputDirBrowser, wired via the panel's extra render
 * prop). The job carries NO vault secrets: carved secrets are bare files in
 * outputDir by design.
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
          {error !== null && <div role="alert" className="text-sm text-red-400">{error}</div>}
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
          <JobDetailPanel
            jobId={selected}
            onDone={onDone}
            extra={({ result, isRunning }) =>
              !isRunning && result?.outputDir !== undefined ? <OutputDirBrowser dir={result.outputDir} /> : null}
          />
        )}
      </div>
    </div>
  );
}
