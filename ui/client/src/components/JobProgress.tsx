import type { JobProgressDTO } from "../api/client";

export function JobProgress({ progress }: { progress?: JobProgressDTO }) {
  if (progress === undefined) return <div className="text-sm text-slate-400">waiting for progress…</div>;
  return (
    <div className="text-sm font-mono">
      examined={progress.examined ?? 0} valid={progress.valid ?? 0} verified={progress.verified ?? 0} elapsed={Math.round((progress.elapsedMs ?? 0) / 1000)}s
    </div>
  );
}
