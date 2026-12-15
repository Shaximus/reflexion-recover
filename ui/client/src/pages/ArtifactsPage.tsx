import { useCallback, useEffect, useState } from "react";
import { startJob } from "../api/client";
import type { JobDTO } from "../api/client";
import { FormShell } from "../components/FormShell";
import { JobDetailPanel } from "../components/JobDetailPanel";
import { OutputDirBrowser } from "../components/OutputDirBrowser";
import { STATUS_COLOR } from "../components/status-color";

type ArtifactType = "browser" | "clipboard" | "shell" | "exports" | "notes" | "all";

function Launcher({ onStarted }: { onStarted: (job: JobDTO) => void }) {
  // Paths are NOT secrets (the registry records them unmasked); the recovered
  // SECRETS land as bare files in outputDir (see the ⚠ convention below).
  const [paths, setPaths] = useState("");
  const [type, setType] = useState<ArtifactType>("all");
  const [outputDir, setOutputDir] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const pathLines = paths.split("\n").map((l) => l.trim()).filter((l) => l.length > 0);
  const canSubmit = pathLines.length > 0;

  const submit = async () => {
    setBusy(true);
    setError(null);
    try {
      const { job } = await startJob("artifacts", {
        paths: pathLines,
        type,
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
      title="New artifacts scan"
      error={error}
      submitLabel={busy ? "starting…" : "start job"}
      onSubmit={() => void submit()}
    >
      <div className="space-y-1">
        <label htmlFor="art-paths" className="text-sm text-slate-400">paths to scan (one per line):</label>
        <textarea
          id="art-paths"
          className="w-full bg-neutral-900 border border-neutral-700 rounded px-2 py-1 text-sm font-mono"
          rows={4}
          placeholder={"/home/you/Documents\n/mnt/backup/exports"}
          value={paths}
          onChange={(e) => setPaths(e.target.value)}
        />
        <div className="text-xs text-slate-400">server-side file/directory paths — must be under the server's allowed roots; blank lines are ignored</div>
      </div>
      <div className="space-y-1">
        <label htmlFor="art-type" className="text-sm text-slate-400">artifact type:</label>
        <select
          id="art-type"
          className="w-full bg-neutral-900 border border-neutral-700 rounded px-2 py-1 text-sm"
          value={type}
          onChange={(e) => setType(e.target.value as ArtifactType)}
        >
          <option value="all">all</option>
          <option value="browser">browser</option>
          <option value="clipboard">clipboard</option>
          <option value="shell">shell</option>
          <option value="exports">exports</option>
          <option value="notes">notes</option>
        </select>
      </div>
      <div className="space-y-1">
        <label htmlFor="art-output-dir" className="text-sm text-slate-400">output directory:</label>
        <input
          id="art-output-dir"
          className="w-full bg-neutral-900 border border-neutral-700 rounded px-2 py-1 text-sm font-mono"
          placeholder="blank = server default <sessionDir>/ui/artifacts-output"
          value={outputDir}
          onChange={(e) => setOutputDir(e.target.value)}
        />
        <div className="text-xs text-amber-500">
          ⚠ recovered secrets are written as BARE FILES in the output directory (default:
          under the gitignored session dir) — secure or wipe them after use
        </div>
      </div>
      {!canSubmit && <div className="text-xs text-slate-400">at least one path is required</div>}
    </FormShell>
  );
}

/**
 * Artifacts page: launcher (server-side paths, one per line + type select
 * defaulting to all + outputDir blank = the server default under the
 * gitignored <sessionDir>/ui/artifacts-output, with the ⚠ secrets-on-disk
 * convention warning) starting an artifacts job, then the shared JobDetailPanel
 * (M4 T3) — SSE live status, NO cancel (the scanner has no cancel seam), and
 * on terminal status the note + hitCount/scannedFileCount (panel summary map)
 * plus a file browser over outputDir (GET /api/fs listing, GET /api/fs/file
 * masked content view with a reveal toggle — OutputDirBrowser, wired via the
 * panel's extra render prop). The job carries NO vault secrets: recovered
 * secrets are bare files in outputDir by design.
 */
export function ArtifactsPage() {
  const [jobs, setJobs] = useState<JobDTO[]>([]);
  const [selected, setSelected] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);

  // The done event carries the final server record — merge it in place so the
  // local list stays artifacts-only (no jobs from other views).
  const onDone = useCallback((job: JobDTO) => {
    setJobs((js) => js.map((j) => (j.jobId === job.jobId ? job : j)));
  }, []);

  return (
    <div className="grid grid-cols-1 lg:grid-cols-2 gap-6 p-4">
      <div className="space-y-6">
        <Launcher onStarted={(job) => { setJobs((js) => [job, ...js]); setSelected(job.jobId); }} />
        <section className="space-y-2">
          <h2 className="text-lg font-semibold">Artifacts jobs</h2>
          {error !== null && <div role="alert" className="text-sm text-red-400">{error}</div>}
          {jobs.length === 0 && <div className="text-sm text-slate-400">no artifacts jobs started yet</div>}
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
