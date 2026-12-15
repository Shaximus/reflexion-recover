import { useCallback, useEffect, useRef, useState } from "react";
import type { ReactNode } from "react";
import { cancelJob, getJob, revealSecrets } from "../api/client";
import type { JobDTO, JobResultDTO } from "../api/client";
import { useJobEvents } from "../api/sse";
import { JobProgress } from "./JobProgress";
import { SecretField } from "./SecretField";
import { STATUS_COLOR } from "./status-color";

// Capabilities whose adapter passes ctx.shouldCancel into the engine (verified
// against ui/server/src/adapters: crack.ts, seed-recover.ts and key-forensics.ts
// do). The cancel button renders only for these, computed here from the job's
// own capability — JobsPage (arbitrary capabilities) needs no per-page prop.
// For key-forensics the flag only affects the REPAIR modes (wif-repair/
// xprv-repair); nonce-reuse/bip85 finish in ms — it is never consulted by them.
const CANCELLABLE_CAPABILITIES = new Set(["crack", "seed-recover", "key-forensics"]);

// Capabilities whose result block only renders at terminal status — the
// pre-migration pages gated artifacts/forensics/wipe summaries on !isRunning
// (found-as-success: a mid-run summary is not the outcome); the cracking
// capabilities render results as they arrive.
const TERMINAL_SUMMARY_ONLY = new Set(["artifacts", "forensics", "wipe"]);

// Per-capability reveal button label; anything else (key-forensics, JobsPage's
// arbitrary capabilities) gets the generic wording the pages used.
const REVEAL_LABELS: Record<string, string> = {
  crack: "reveal password",
  "passphrase-crack": "reveal passphrase",
  "brain-crack": "reveal passphrase",
};

/**
 * Result summary, per capability — mirrors exactly what each page rendered
 * before the M4 T3 extraction. Unknown capabilities fall through to the
 * generic seed-recover/Jobs rendering (found/candidates/elapsed + addresses +
 * note). artifacts/forensics/wipe note-as-truth styling included.
 */
function ResultSummary({ capability, result }: { capability: string; result: JobResultDTO }) {
  const note = result.note ?? "";
  switch (capability) {
    case "crack":
      return (
        <div className="text-sm font-mono space-y-0.5">
          <div>found: {String(result.found)}</div>
          <div>candidates tested: {result.candidatesTested ?? 0}</div>
          <div>elapsed: {Math.round((result.elapsedMs ?? 0) / 1000)}s</div>
          {result.throughput !== undefined && <div>throughput: {Math.round(result.throughput)} cand/s</div>}
          {result.passwordRecovered !== undefined && <div>password recovered: {String(result.passwordRecovered)}</div>}
          {result.mnemonicRecovered !== undefined && <div>mnemonic recovered: {String(result.mnemonicRecovered)}</div>}
          {result.walletType !== undefined && <div>wallet type: {result.walletType}</div>}
          {result.detected !== undefined && <div>detected: {Math.round(result.detected * 100)}%</div>}
          {note !== "" && <div className="text-slate-400">{result.note}</div>}
        </div>
      );
    case "passphrase-crack":
    case "brain-crack":
      return (
        <div className="text-sm font-mono space-y-0.5">
          <div>found: {String(result.found)}</div>
          <div>candidates tested: {result.candidatesTested ?? 0}</div>
          <div>elapsed: {Math.round((result.elapsedMs ?? 0) / 1000)}s</div>
          {result.throughput !== undefined && <div>throughput: {Math.round(result.throughput)} cand/s</div>}
          {result.passphraseRecovered !== undefined && <div>passphrase recovered: {String(result.passphraseRecovered)}</div>}
          {/* brain-crack-only field; passphrase-crack results never carry it */}
          {result.invalidKeysSkipped !== undefined && <div>invalid keys skipped: {result.invalidKeysSkipped}</div>}
          {result.coin !== undefined && <div>coin: {result.coin}</div>}
          {result.address !== undefined && <div>address: {result.address}</div>}
          {note !== "" && <div className="text-slate-400">{result.note}</div>}
        </div>
      );
    case "key-forensics":
      return (
        <div className="text-sm font-mono space-y-0.5">
          <div>found: {String(result.found)}</div>
          {note !== "" && <div className="text-slate-400 break-all">{result.note}</div>}
        </div>
      );
    case "artifacts":
      return (
        <div className="text-sm font-mono space-y-0.5">
          {/* Found-as-success: the scan RAN even at 0 hits — the note is the
              human truth and the counts are the detail (raw found is plumbing). */}
          {note !== "" && <div className="text-emerald-400 break-all">{result.note}</div>}
          {result.hitCount !== undefined && <div>hits: {result.hitCount}</div>}
          {result.scannedFileCount !== undefined && <div>files scanned: {result.scannedFileCount}</div>}
          {result.outputDir !== undefined && <div className="text-slate-400 break-all">outputDir: {result.outputDir}</div>}
        </div>
      );
    case "forensics":
      return (
        <div className="text-sm font-mono space-y-0.5">
          {/* Found-as-success: the carve RAN even at candidateCount 0 — the
              note is the human truth and the count is the detail (raw found
              is plumbing). */}
          {note !== "" && <div className="text-emerald-400 break-all">{result.note}</div>}
          {result.candidateCount !== undefined && <div>candidates carved: {result.candidateCount}</div>}
          {/* T3 JSDoc carry-forward — the honest-copy contract of the count: */}
          <div className="text-xs text-slate-400">
            candidateCount covers structural wallet fragments only — plaintext mnemonic/key
            carves appear as files in the output directory
          </div>
          {result.outputDir !== undefined && <div className="text-slate-400 break-all">outputDir: {result.outputDir}</div>}
        </div>
      );
    case "wipe":
      // Found-as-success: a completed wipe reports status "found" with the
      // note as the human truth; the raw found boolean is never shown.
      return result.note !== undefined ? (
        <div className="text-sm text-emerald-400 font-mono">{result.note}</div>
      ) : null;
    default:
      return (
        <div className="text-sm font-mono">
          <div>found: {String(result.found)}</div>
          <div>candidates tested: {result.candidatesTested ?? 0}</div>
          <div>elapsed: {Math.round((result.elapsedMs ?? 0) / 1000)}s</div>
          {(result.addresses ?? []).map((a) => (
            <div key={a} className="break-all text-emerald-400">{a}</div>
          ))}
          {note !== "" && <div className="text-slate-400">{result.note}</div>}
        </div>
      );
  }
}

/** State handed to the per-page `extra` render prop (page-specific terminal
 * sections: OutputDirBrowser for artifacts/forensics, grids, etc.). */
export interface JobDetailExtraContext {
  job: JobDTO | null;
  result?: JobResultDTO;
  isRunning: boolean;
}

/**
 * Shared job-detail panel (M4 T3) — the ONE Detail implementation that
 * replaces the eight drifted per-page copies. Owns: the useJobEvents SSE
 * hookup, the refetch-on-status (cancelled-guarded in BOTH branches), the
 * JobProgress rendering, the cancel button (only for CANCELLABLE_CAPABILITIES,
 * derived from the job's own capability), the secretAvailable-gated reveal,
 * and the per-capability result summary. Fixes the inherited nits once:
 * the refetch catch is cancelled-guarded, error+secrets clear on jobId
 * change, reveal()/cancel() drops stale async results, and SecretField's
 * copy-setTimeout is cleaned up. Page-specific terminal content comes in
 * via the `extra` render prop; pages keep their launchers and lists.
 */
export function JobDetailPanel({ jobId, onDone, extra }: {
  jobId: string | null;
  onDone?: (job: JobDTO) => void;
  extra?: (ctx: JobDetailExtraContext) => ReactNode;
}) {
  const stableOnDone = useCallback((job: JobDTO) => onDone?.(job), [onDone]);
  const live = useJobEvents(jobId, stableOnDone);
  const [job, setJob] = useState<JobDTO | null>(null);
  const [secrets, setSecrets] = useState<{ name: string; value: string }[] | null>(null);
  const [error, setError] = useState<string | null>(null);
  // Bumped on jobId change and unmount: async results captured with a stale
  // generation (reveal, cancel) are dropped instead of landing on the wrong
  // job or an unmounted tree.
  const generation = useRef(0);

  useEffect(() => {
    if (jobId === null) return;
    let cancelled = false;
    void getJob(jobId)
      .then(({ job: rec }) => { if (!cancelled) setJob(rec); })
      .catch((e) => { if (!cancelled) setError(e instanceof Error ? e.message : String(e)); });
    return () => { cancelled = true; };
  }, [jobId, live.status]);

  useEffect(() => {
    // jobId change: drop the previous job's record, secrets and error at the
    // effect start so no previous-job data ever renders over the new jobId
    // (no flash, no stale error).
    setJob(null);
    setSecrets(null);
    setError(null);
    return () => { generation.current += 1; };
  }, [jobId]);

  if (jobId === null) return null;

  const status = live.status ?? job?.status ?? "queued";
  const isRunning = status === "queued" || status === "running";
  const capability = job?.capability ?? "";
  const result = live.result ?? job?.result;

  const reveal = async () => {
    const gen = generation.current;
    setError(null);
    try {
      const res = await revealSecrets(jobId);
      if (generation.current !== gen) return;
      setSecrets(res.secrets);
    } catch (e) {
      if (generation.current !== gen) return;
      setError(e instanceof Error ? e.message : String(e));
    }
  };

  const cancel = async () => {
    const gen = generation.current;
    try {
      await cancelJob(jobId);
    } catch (e) {
      if (generation.current !== gen) return;
      setError(e instanceof Error ? e.message : String(e));
    }
  };

  if (job === null && live.status === undefined) {
    // getJob failed before any SSE event landed: terminal error card instead
    // of an indefinite "loading job…" spinner.
    if (error !== null) {
      return (
        <section className="space-y-2 border border-red-700 rounded p-3">
          <div className="font-mono text-sm text-slate-400">{jobId}</div>
          <div role="alert" className="text-sm text-red-400">{error}</div>
        </section>
      );
    }
    return <div className="text-sm text-slate-400">loading job…</div>;
  }

  return (
    <section className="space-y-3 border border-neutral-700 rounded p-3">
      <div className="flex items-center gap-2">
        <span className="font-mono text-sm">{job?.capability ?? jobId}</span>
        <span className={`px-2 py-0.5 text-xs rounded ${STATUS_COLOR[status] ?? "bg-slate-700"}`}>{status}</span>
        <span className="text-xs text-slate-400">{live.connected ? "live" : "offline"}</span>
      </div>
      {isRunning && (
        <>
          <JobProgress progress={live.progress ?? job?.progress} />
          {CANCELLABLE_CAPABILITIES.has(capability) && (
            <button className="px-2 py-0.5 text-xs border rounded hover:bg-neutral-800" onClick={() => void cancel()}>
              cancel
            </button>
          )}
        </>
      )}
      {job?.error !== undefined && <div role="alert" className="text-sm text-red-400 font-mono">{job.error}</div>}
      {error !== null && <div role="alert" className="text-sm text-red-400">{error}</div>}
      {result !== undefined && (!TERMINAL_SUMMARY_ONLY.has(capability) || !isRunning) && (
        <ResultSummary capability={capability} result={result} />
      )}
      {!isRunning && job?.secretAvailable === true && (
        secrets === null ? (
          <button className="px-2 py-0.5 text-xs border rounded hover:bg-neutral-800" onClick={() => void reveal()}>
            {REVEAL_LABELS[capability] ?? "reveal secrets"}
          </button>
        ) : (
          <div className="space-y-1">
            {secrets.map((s) => (
              <SecretField key={s.name} name={s.name} value={s.value} />
            ))}
          </div>
        )
      )}
      {extra !== undefined && extra({ job, result, isRunning })}
    </section>
  );
}
