import { useCallback, useEffect, useState } from "react";
import { getJob, listProfiles, revealSecrets, startJob } from "../api/client";
import type { JobDTO, ProfileEntryDTO } from "../api/client";
import { useJobEvents } from "../api/sse";
import { FormShell } from "../components/FormShell";
import { JobProgress } from "../components/JobProgress";
import { MaskedTextarea } from "../components/MaskedTextarea";
import { SecretField } from "../components/SecretField";
import { STATUS_COLOR } from "../components/status-color";

const CUSTOM = "__custom__";

type Coin = "btc" | "eth" | "cosmos";

function Launcher({ onStarted }: { onStarted: (job: JobDTO) => void }) {
  // Request-body secret: typed/pasted by the operator, React state only —
  // never persisted; the registry masks the `mnemonic` param on disk.
  const [mnemonic, setMnemonic] = useState("");
  const [address, setAddress] = useState("");
  const [coin, setCoin] = useState<Coin>("btc");
  const [profiles, setProfiles] = useState<ProfileEntryDTO[] | null>(null);
  const [profileSel, setProfileSel] = useState("");
  const [customProfile, setCustomProfile] = useState("");
  const [addresses, setAddresses] = useState("1");
  const [gpu, setGpu] = useState(true);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    let cancelled = false;
    listProfiles()
      .then(({ profiles: list }) => {
        if (cancelled) return;
        setProfiles(list);
        setProfileSel(list.length > 0 ? list[0]?.path ?? "" : CUSTOM);
      })
      .catch((e) => { if (!cancelled) setError(e instanceof Error ? e.message : String(e)); });
    return () => { cancelled = true; };
  }, []);

  const profileFile = profileSel === CUSTOM ? customProfile.trim() : profileSel;
  const addressesNum = Number.parseInt(addresses, 10);
  const canSubmit =
    mnemonic.trim().length > 0 &&
    address.trim().length > 0 &&
    profileFile.length > 0 &&
    Number.isFinite(addressesNum) && addressesNum > 0;

  const submit = async () => {
    setBusy(true);
    setError(null);
    try {
      const { job } = await startJob("passphrase-crack", {
        mnemonic: mnemonic.trim(),
        address: address.trim(),
        coin,
        profileFile,
        addresses: addressesNum,
        gpu,
      });
      onStarted(job);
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
      title="New passphrase-crack job"
      error={error}
      submitLabel={busy ? "starting…" : "start job"}
      onSubmit={() => void submit()}
    >
      <div className="space-y-1">
        <div className="text-sm text-slate-400">mnemonic (the correct BIP-39 seed phrase):</div>
        <MaskedTextarea
          value={mnemonic}
          onChange={setMnemonic}
          placeholder="word1 word2 … word12/18/24"
        />
      </div>
      <div className="space-y-1">
        <div className="text-sm text-slate-400">address (derived with the passphrase — the oracle):</div>
        <input
          className={inputCls}
          placeholder="bc1… / 0x… / cosmos1…"
          value={address}
          onChange={(e) => setAddress(e.target.value)}
        />
      </div>
      <div className="space-y-1">
        <div className="text-sm text-slate-400">coin:</div>
        <select
          className="w-full bg-neutral-900 border border-neutral-700 rounded px-2 py-1 text-sm"
          value={coin}
          onChange={(e) => setCoin(e.target.value as Coin)}
        >
          <option value="btc">btc</option>
          <option value="eth">eth</option>
          <option value="cosmos">cosmos</option>
        </select>
      </div>
      <div className="space-y-1">
        <div className="text-sm text-slate-400">profile:</div>
        <select
          className="w-full bg-neutral-900 border border-neutral-700 rounded px-2 py-1 text-sm"
          value={profileSel}
          onChange={(e) => setProfileSel(e.target.value)}
        >
          {(profiles ?? []).map((p) => (
            <option key={p.path} value={p.path}>{p.name}</option>
          ))}
          <option value={CUSTOM}>custom path…</option>
        </select>
        {profileSel === CUSTOM && (
          <input
            className={`${inputCls} mt-1`}
            placeholder="/path/to/profile.json"
            value={customProfile}
            onChange={(e) => setCustomProfile(e.target.value)}
          />
        )}
      </div>
      <div className="space-y-1">
        <div className="text-sm text-slate-400">address indices per candidate:</div>
        <input
          className={inputCls}
          type="number"
          min={1}
          value={addresses}
          onChange={(e) => setAddresses(e.target.value)}
        />
        <div className="text-xs text-slate-400">default 1 — raise if the wallet address sits deeper</div>
      </div>
      <label className="flex items-center gap-2 text-sm">
        <input type="checkbox" checked={gpu} onChange={(e) => setGpu(e.target.checked)} />
        GPU (hashcat) — default on, matches CLI
      </label>
      {!canSubmit && <div className="text-xs text-slate-400">mnemonic, address and profile path are required</div>}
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

  // NO cancel button: the passphrase engine has no cancel seam (see
  // adapters/passphrase-crack.ts) — the job runs to completion once started.
  // Live counters may never arrive mid-run (engine progress is not wired for
  // this adapter); JobProgress shows its waiting state until terminal.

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
          <div>candidates tested: {result.candidatesTested ?? 0}</div>
          <div>elapsed: {Math.round((result.elapsedMs ?? 0) / 1000)}s</div>
          {result.throughput !== undefined && <div>throughput: {Math.round(result.throughput)} cand/s</div>}
          {result.passphraseRecovered !== undefined && <div>passphrase recovered: {String(result.passphraseRecovered)}</div>}
          {result.coin !== undefined && <div>coin: {result.coin}</div>}
          {result.address !== undefined && <div>address: {result.address}</div>}
          {(result.note ?? "") !== "" && <div className="text-slate-400">{result.note}</div>}
        </div>
      )}
      {!isRunning && job?.secretAvailable === true && (
        secrets === null ? (
          <button className="px-2 py-0.5 text-xs border rounded hover:bg-neutral-800" onClick={() => void reveal()}>
            reveal passphrase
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
 * Passphrase-crack page: launcher (masked mnemonic + oracle address + coin +
 * profile from /api/profiles or a custom path + address-index count + GPU
 * toggle defaulting to on for CLI parity) starting a passphrase-crack job,
 * then the M1 job-detail pattern — SSE live status, NO cancel (the engine has
 * no cancel seam), and on terminal status the engine summary plus a
 * SecretField reveal for the recovered passphrase. The mnemonic is a
 * request-body secret: React state only, never persisted.
 */
export function PassphraseCrackPage() {
  const [jobs, setJobs] = useState<JobDTO[]>([]);
  const [selected, setSelected] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);

  // The done event carries the final server record — merge it in place so the
  // local list stays passphrase-crack-only (no jobs from other views).
  const onDone = useCallback((job: JobDTO) => {
    setJobs((js) => js.map((j) => (j.jobId === job.jobId ? job : j)));
  }, []);

  return (
    <div className="grid grid-cols-1 lg:grid-cols-2 gap-6 p-4">
      <div className="space-y-6">
        <Launcher onStarted={(job) => { setJobs((js) => [job, ...js]); setSelected(job.jobId); }} />
        <section className="space-y-2">
          <h2 className="text-lg font-semibold">Passphrase-crack jobs</h2>
          {error !== null && <div className="text-sm text-red-400">{error}</div>}
          {jobs.length === 0 && <div className="text-sm text-slate-400">no passphrase-crack jobs started yet</div>}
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
