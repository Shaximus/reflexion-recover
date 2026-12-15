import { useCallback, useEffect, useState } from "react";
import { getJob, revealSecrets, startJob } from "../api/client";
import type { JobDTO } from "../api/client";
import { useJobEvents } from "../api/sse";
import { FormShell } from "../components/FormShell";
import { JobProgress } from "../components/JobProgress";
import { MaskedTextarea } from "../components/MaskedTextarea";
import { SecretField } from "../components/SecretField";
import { STATUS_COLOR } from "../components/status-color";

type Mode = "wif-repair" | "xprv-repair" | "nonce-reuse" | "bip85";

function Launcher({ onStarted }: { onStarted: (job: JobDTO) => void }) {
  const [mode, setMode] = useState<Mode>("wif-repair");
  // Request-body secrets: typed/pasted by the operator, React state only —
  // the wire param is `privkey` (SECRET_KEY-matched → registry-masked) and
  // the adapter maps it to the command's key field.
  const [privkey, setPrivkey] = useState("");
  const [maxUnknown, setMaxUnknown] = useState("2");
  const [all, setAll] = useState(false);
  const [signatures, setSignatures] = useState("");
  const [pubkey, setPubkey] = useState("");
  const [mnemonic, setMnemonic] = useState("");
  const [apps, setApps] = useState("");
  const [indices, setIndices] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const isRepair = mode === "wif-repair" || mode === "xprv-repair";
  const maxUnknownNum = Number.parseInt(maxUnknown, 10);
  const canSubmit =
    (isRepair && privkey.trim().length > 0 && Number.isFinite(maxUnknownNum) && maxUnknownNum >= 1) ||
    (mode === "nonce-reuse" && signatures.trim().length > 0) ||
    (mode === "bip85" && mnemonic.trim().length > 0);

  const submit = async () => {
    setBusy(true);
    setError(null);
    try {
      const params: Record<string, unknown> = { mode };
      if (isRepair) {
        params.privkey = privkey.trim();
        // Server clamps to 1..4; default 2 is the UI guard for the blocking
        // synchronous repair enumeration (CLI default is 4).
        params.maxUnknown = maxUnknownNum;
        params.all = all;
      } else if (mode === "nonce-reuse") {
        params.signatures = signatures.trim();
        if (pubkey.trim().length > 0) params.pubkey = pubkey.trim();
      } else {
        params.mnemonic = mnemonic.trim();
        if (apps.trim().length > 0) params.apps = apps.trim();
        if (indices.trim().length > 0) params.indices = indices.trim();
      }
      const { job } = await startJob("key-forensics", params);
      onStarted(job);
      setPrivkey("");
      setMnemonic("");
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e));
    } finally {
      setBusy(false);
    }
  };

  const inputCls = "w-full bg-neutral-900 border border-neutral-700 rounded px-2 py-1 text-sm font-mono";
  return (
    <FormShell
      title="New key-forensics job"
      error={error}
      submitLabel={busy ? "starting…" : "start job"}
      onSubmit={() => void submit()}
    >
      <div className="space-y-1">
        <div className="text-sm text-slate-400">mode:</div>
        <select
          className="w-full bg-neutral-900 border border-neutral-700 rounded px-2 py-1 text-sm"
          value={mode}
          onChange={(e) => setMode(e.target.value as Mode)}
        >
          <option value="wif-repair">wif-repair</option>
          <option value="xprv-repair">xprv-repair</option>
          <option value="nonce-reuse">nonce-reuse</option>
          <option value="bip85">bip85</option>
        </select>
      </div>
      {isRepair && (
        <div className="text-xs text-amber-500 border border-amber-700 rounded px-2 py-1">
          Repair enumeration runs synchronously on the server — the UI may be briefly unresponsive; keep maxUnknown low.
        </div>
      )}
      {isRepair ? (
        <>
          <div className="space-y-1">
            <div className="text-sm text-slate-400">damaged key material (WIF or xprv):</div>
            <MaskedTextarea value={privkey} onChange={setPrivkey} placeholder="damaged WIF / xprv / hex" />
          </div>
          <div className="space-y-1">
            <div className="text-sm text-slate-400">maxUnknown (mask-count cap):</div>
            <input
              className={inputCls}
              type="number"
              min={1}
              max={4}
              value={maxUnknown}
              onChange={(e) => setMaxUnknown(e.target.value)}
            />
            <div className="text-xs text-slate-400">1–4 (server clamps); default 2 keeps the blocking repair fast — CLI default is 4</div>
          </div>
          <label className="flex items-center gap-2 text-sm">
            <input type="checkbox" checked={all} onChange={(e) => setAll(e.target.checked)} />
            enumerate all valid repairs (default: stop at the first)
          </label>
        </>
      ) : mode === "nonce-reuse" ? (
        <>
          <div className="space-y-1">
            <div className="text-sm text-slate-400">signatures file (server-side absolute path):</div>
            <input
              className={inputCls}
              placeholder="/path/to/signatures"
              value={signatures}
              onChange={(e) => setSignatures(e.target.value)}
            />
            <div className="text-xs text-slate-400">resolved within the server's allowed roots</div>
          </div>
          <div className="space-y-1">
            <div className="text-sm text-slate-400">pubkey (optional, 66/130-hex — for verification):</div>
            <input
              className={inputCls}
              placeholder="04…"
              value={pubkey}
              onChange={(e) => setPubkey(e.target.value)}
            />
          </div>
        </>
      ) : (
        <>
          <div className="space-y-1">
            <div className="text-sm text-slate-400">parent mnemonic (BIP-39):</div>
            <MaskedTextarea value={mnemonic} onChange={setMnemonic} placeholder="word1 word2 … word12/18/24" />
          </div>
          <div className="space-y-1">
            <div className="text-sm text-slate-400">apps (comma-separated BIP-85 app numbers):</div>
            <input
              className={inputCls}
              placeholder="blank = CLI default (2,32,39,128169)"
              value={apps}
              onChange={(e) => setApps(e.target.value)}
            />
          </div>
          <div className="space-y-1">
            <div className="text-sm text-slate-400">indices (index spec):</div>
            <input
              className={inputCls}
              placeholder='blank = CLI default "0-4" (or a list like "0,2,3")'
              value={indices}
              onChange={(e) => setIndices(e.target.value)}
            />
          </div>
        </>
      )}
      {!canSubmit && (
        <div className="text-xs text-slate-400">
          {isRepair && "damaged key material is required"}
          {mode === "nonce-reuse" && "signatures file path is required"}
          {mode === "bip85" && "parent mnemonic is required"}
        </div>
      )}
    </FormShell>
  );
}

function Detail({ jobId, onDone }: { jobId: string; onDone: (job: JobDTO) => void }) {
  const live = useJobEvents(jobId, useCallback(onDone, [onDone]));
  const [job, setJob] = useState<JobDTO | null>(null);
  const [secrets, setSecrets] = useState<{ name: string; value: string }[] | null>(null);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    let cancelled = false;
    void getJob(jobId)
      .then(({ job: rec }) => { if (!cancelled) setJob(rec); })
      .catch((e) => setError(e instanceof Error ? e.message : String(e)));
    return () => { cancelled = true; };
  }, [jobId, live.status]);

  useEffect(() => {
    setSecrets(null);
  }, [jobId]);

  const status = live.status ?? job?.status ?? "queued";
  const isRunning = status === "queued" || status === "running";

  const reveal = async () => {
    setError(null);
    try {
      const res = await revealSecrets(jobId);
      setSecrets(res.secrets);
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e));
    }
  };

  // NO cancel button: runKeyForensics takes no shouldCancel (see
  // adapters/key-forensics.ts) — repair runs run to completion once started;
  // the maxUnknown cap bounds the work. Nonce-reuse/bip85 are fast (<1s).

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
      {result !== undefined && (
        <div className="text-sm font-mono space-y-0.5">
          <div>found: {String(result.found)}</div>
          {(result.note ?? "") !== "" && <div className="text-slate-400 break-all">{result.note}</div>}
        </div>
      )}
      {!isRunning && job?.secretAvailable === true && (
        secrets === null ? (
          <button className="px-2 py-0.5 text-xs border rounded hover:bg-neutral-800" onClick={() => void reveal()}>
            reveal secrets
          </button>
        ) : (
          <div className="space-y-1">
            {secrets.map((s) => (
              <SecretField key={s.name} name={s.name} value={s.value} />
            ))}
          </div>
        )
      )}
    </section>
  );
}

/**
 * Key-forensics page: launcher with a mode select (wif-repair / xprv-repair /
 * nonce-reuse / bip85) switching the form — repair modes take masked damaged
 * key material (wire name `privkey`) + maxUnknown (default 2, server clamps
 * 1..4) + an enumerate-all toggle and show the synchronous-repair warning;
 * nonce-reuse takes a signatures file path + optional pubkey; bip85 takes the
 * parent mnemonic + apps/indices (blank = CLI defaults). Then the M1
 * job-detail pattern — SSE live status, NO cancel (no engine cancel seam),
 * and on terminal status the engine note plus a SecretField reveal for the
 * recovered key material (names come from the server).
 */
export function KeyForensicsPage() {
  const [jobs, setJobs] = useState<JobDTO[]>([]);
  const [selected, setSelected] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);

  // The done event carries the final server record — merge it in place so the
  // local list stays key-forensics-only (no jobs from other views).
  const onDone = useCallback((job: JobDTO) => {
    setJobs((js) => js.map((j) => (j.jobId === job.jobId ? job : j)));
  }, []);

  return (
    <div className="grid grid-cols-1 lg:grid-cols-2 gap-6 p-4">
      <div className="space-y-6">
        <Launcher onStarted={(job) => { setJobs((js) => [job, ...js]); setSelected(job.jobId); }} />
        <section className="space-y-2">
          <h2 className="text-lg font-semibold">Key-forensics jobs</h2>
          {error !== null && <div className="text-sm text-red-400">{error}</div>}
          {jobs.length === 0 && <div className="text-sm text-slate-400">no key-forensics jobs started yet</div>}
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
