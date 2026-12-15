import type { JobProgressDTO } from "../api/client";

// Per-field counter rendering: each counter renders only when the server sent
// it — no zero base line for fields the engine does not emit (crack reports
// candidatesTested only; seed-recover keeps the full examined/valid/verified/
// elapsed line; passphrase-crack/brain-crack: tested). No per-engine forks —
// render whatever the server sent; "waiting for progress…" only when NO
// counters are present.
export function JobProgress({ progress }: { progress?: JobProgressDTO }) {
  const parts: string[] = [];
  if (progress !== undefined) {
    if (progress.examined !== undefined) parts.push(`examined=${progress.examined}`);
    if (progress.valid !== undefined) parts.push(`valid=${progress.valid}`);
    if (progress.verified !== undefined) parts.push(`verified=${progress.verified}`);
    if (progress.elapsedMs !== undefined) parts.push(`elapsed=${Math.round(progress.elapsedMs / 1000)}s`);
    if (progress.candidatesTested !== undefined) parts.push(`candidatesTested=${progress.candidatesTested}`);
    if (progress.tested !== undefined) parts.push(`tested=${progress.tested}`);
  }
  if (parts.length === 0) return <div className="text-sm text-slate-400">waiting for progress…</div>;
  return <div className="text-sm font-mono">{parts.join(" ")}</div>;
}
