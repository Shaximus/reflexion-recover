import { useCallback, useEffect, useState } from "react";
import { listProfiles, startJob } from "../api/client";
import type { JobDTO, ProfileEntryDTO } from "../api/client";
import { FormShell } from "../components/FormShell";
import { JobDetailPanel } from "../components/JobDetailPanel";
import { MaskedTextarea } from "../components/MaskedTextarea";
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
        <label htmlFor="pc-mnemonic" className="text-sm text-slate-400">mnemonic (the correct BIP-39 seed phrase):</label>
        <MaskedTextarea
          id="pc-mnemonic"
          value={mnemonic}
          onChange={setMnemonic}
          placeholder="word1 word2 … word12/18/24"
        />
      </div>
      <div className="space-y-1">
        <label htmlFor="pc-address" className="text-sm text-slate-400">address (derived with the passphrase — the oracle):</label>
        <input
          id="pc-address"
          className={inputCls}
          placeholder="bc1… / 0x… / cosmos1…"
          value={address}
          onChange={(e) => setAddress(e.target.value)}
        />
      </div>
      <div className="space-y-1">
        <label htmlFor="pc-coin" className="text-sm text-slate-400">coin:</label>
        <select
          id="pc-coin"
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
        <label htmlFor="pc-profile" className="text-sm text-slate-400">profile:</label>
        <select
          id="pc-profile"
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
            aria-label="custom profile path"
            value={customProfile}
            onChange={(e) => setCustomProfile(e.target.value)}
          />
        )}
      </div>
      <div className="space-y-1">
        <label htmlFor="pc-addresses" className="text-sm text-slate-400">address indices per candidate:</label>
        <input
          id="pc-addresses"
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

/**
 * Passphrase-crack page: launcher (masked mnemonic + oracle address + coin +
 * profile from /api/profiles or a custom path + address-index count + GPU
 * toggle defaulting to on for CLI parity) starting a passphrase-crack job,
 * then the shared JobDetailPanel (M4 T3) — SSE live status, NO cancel (the
 * engine has no cancel seam, so the panel renders no cancel for this
 * capability), and on terminal status the engine summary plus a SecretField
 * reveal for the recovered passphrase. The mnemonic is a request-body secret:
 * React state only, never persisted.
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
          {error !== null && <div role="alert" className="text-sm text-red-400">{error}</div>}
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
          <JobDetailPanel jobId={selected} onDone={onDone} />
        )}
      </div>
    </div>
  );
}
