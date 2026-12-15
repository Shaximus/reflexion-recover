import type { JobProgressDTO } from "../api/client";

// Generic counter rendering (M4): the seed-recover line stays as-is, and any
// additional live-seam counter that arrives (crack: candidatesTested;
// passphrase-crack/brain-crack: tested) renders when present. No per-engine
// forks — render whatever the server sent.
export function JobProgress({ progress }: { progress?: JobProgressDTO }) {
  if (progress === undefined) return <div className="text-sm text-slate-400">waiting for progress…</div>;
  const seams: string[] = [];
  if (typeof progress.candidatesTested === "number") seams.push(`candidatesTested=${progress.candidatesTested}`);
  if (typeof progress.tested === "number") seams.push(`tested=${progress.tested}`);
  return (
    <div className="text-sm font-mono">
      examined={progress.examined ?? 0} valid={progress.valid ?? 0} verified={progress.verified ?? 0} elapsed={Math.round((progress.elapsedMs ?? 0) / 1000)}s
      {seams.length > 0 && <span> {seams.join(" ")}</span>}
    </div>
  );
}
