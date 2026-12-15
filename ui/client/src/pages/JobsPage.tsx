import { useCallback, useEffect, useState } from "react";
import { cancelJob, listJobs, revealSecrets, startJob } from "../api/client";
import type { JobDTO } from "../api/client";
import { useJobEvents } from "../api/sse";
import { JobProgress } from "../components/JobProgress";
import { SecretField } from "../components/SecretField";

type Coin = "btc" | "eth" | "cosmos";

const STATUS_COLOR: Record<string, string> = {
  queued: "bg-slate-700",
  running: "bg-blue-600",
  found: "bg-emerald-600",
  "not-found": "bg-amber-600",
  failed: "bg-red-600",
  cancelled: "bg-slate-500",
  interrupted: "bg-slate-500",
};

function Launcher({ onStarted }: { onStarted: (job: JobDTO) => void }) {
  const [phrase, setPhrase] = useState("");
  const [knownAddress, setKnownAddress] = useState("");
  const [coin, setCoin] = useState<Coin>("btc");
  const [passphrase, setPassphrase] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const submit = async () => {
    setBusy(true);
    setError(null);
    try {
      const params: Record<string, unknown> = {
        phrase: phrase.trim(),
        knownAddress: knownAddress.trim(),
        coin,
      };
      if (passphrase.length > 0) params.passphrase = passphrase;
      const { job } = await startJob("seed-recover", params);
      onStarted(job);
      setPhrase("");
      setKnownAddress("");
      setPassphrase("");
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e));
    } finally {
      setBusy(false);
    }
  };

  const inputCls = "w-full bg-neutral-900 border border-neutral-700 rounded px-2 py-1 text-sm font-mono";
  return (
    <section className="space-y-2">
      <h2 className="text-lg font-semibold">New recovery job</h2>
      <div className="text-sm text-slate-400">capability: seed-recover (M1)</div>
      <textarea
        className={`${inputCls} h-20`}
        placeholder="seed phrase or one word per line"
        value={phrase}
        onChange={(e) => setPhrase(e.target.value)}
      />
      <input
        className={inputCls}
        placeholder="known address"
        value={knownAddress}
        onChange={(e) => setKnownAddress(e.target.value)}
      />
      <div className="flex gap-2">
        <select
          className="bg-neutral-900 border border-neutral-700 rounded px-2 py-1 text-sm"
          value={coin}
          onChange={(e) => setCoin(e.target.value as Coin)}
        >
          <option value="btc">btc</option>
          <option value="eth">eth</option>
          <option value="cosmos">cosmos</option>
        </select>
        <input
          className={`${inputCls} flex-1`}
          placeholder="passphrase (optional)"
          value={passphrase}
          onChange={(e) => setPassphrase(e.target.value)}
        />
        <button
          className="px-3 py-1 text-sm rounded bg-emerald-700 hover:bg-emerald-600 disabled:opacity-50"
          disabled={busy || phrase.trim().length === 0 || knownAddress.trim().length === 0}
          onClick={() => void submit()}
        >
          {busy ? "starting…" : "start job"}
        </button>
      </div>
      {error !== null && <div className="text-sm text-red-400">{error}</div>}
    </section>
  );
}

function Detail({ jobId, onDone }: { jobId: string; onDone: (job: JobDTO) => void }) {
  const live = useJobEvents(jobId, useCallback(onDone, [onDone]));
  const [job, setJob] = useState<JobDTO | null>(null);
  const [secrets, setSecrets] = useState<{ name: string; value: string }[] | null>(null);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    let cancelled = false;
    void listJobs()
      .then(({ jobs }) => {
        if (!cancelled) setJob(jobs.find((j) => j.jobId === jobId) ?? null);
      })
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

  const cancel = async () => {
    try {
      await cancelJob(jobId);
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e));
    }
  };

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
      {isRunning && (
        <>
          <JobProgress progress={live.progress ?? job?.progress} />
          <button className="px-2 py-0.5 text-xs border rounded hover:bg-neutral-800" onClick={() => void cancel()}>
            cancel
          </button>
        </>
      )}
      {job?.error !== undefined && <div className="text-sm text-red-400 font-mono">{job.error}</div>}
      {error !== null && <div className="text-sm text-red-400">{error}</div>}
      {(live.result ?? job?.result) !== undefined && (
        <div className="text-sm font-mono">
          <div>found: {String((live.result ?? job?.result)?.found)}</div>
          <div>candidates tested: {(live.result ?? job?.result)?.candidatesTested ?? 0}</div>
          <div>elapsed: {Math.round(((live.result ?? job?.result)?.elapsedMs ?? 0) / 1000)}s</div>
          {((live.result ?? job?.result)?.addresses ?? []).map((a) => (
            <div key={a} className="break-all text-emerald-400">{a}</div>
          ))}
          {((live.result ?? job?.result)?.note ?? "") !== "" && (
            <div className="text-slate-400">{(live.result ?? job?.result)?.note}</div>
          )}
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

export function JobsPage({ initialSelectedJobId }: { initialSelectedJobId?: string } = {}) {
  const [jobs, setJobs] = useState<JobDTO[]>([]);
  const [selected, setSelected] = useState<string | null>(initialSelectedJobId ?? null);
  const [error, setError] = useState<string | null>(null);

  const refresh = useCallback(() => {
    listJobs()
      .then(({ jobs: list }) => setJobs(list))
      .catch((e) => setError(e instanceof Error ? e.message : String(e)));
  }, []);

  useEffect(() => { refresh(); }, [refresh]);

  const onDone = useCallback((_job: JobDTO) => { refresh(); }, [refresh]);

  return (
    <div className="grid grid-cols-1 lg:grid-cols-2 gap-6 p-4">
      <div className="space-y-6">
        <Launcher onStarted={(job) => { setJobs((js) => [job, ...js]); setSelected(job.jobId); }} />
        <section className="space-y-2">
          <h2 className="text-lg font-semibold">Jobs</h2>
          {error !== null && <div className="text-sm text-red-400">{error}</div>}
          {jobs.length === 0 && <div className="text-sm text-slate-400">no jobs yet</div>}
          <ul className="space-y-1">
            {jobs.map((j) => (
              <li key={j.jobId}>
                <button
                  className={`w-full text-left px-2 py-1 rounded border ${selected === j.jobId ? "border-emerald-600 bg-neutral-900" : "border-neutral-800 hover:bg-neutral-900"}`}
                  onClick={() => setSelected(j.jobId)}
                >
                  <span className="text-sm font-mono">{j.capability}</span>{" "}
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
          <div className="text-sm text-slate-400">select a job to view details</div>
        ) : (
          <Detail jobId={selected} onDone={onDone} />
        )}
      </div>
    </div>
  );
}
