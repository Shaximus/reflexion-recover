import { useCallback, useEffect, useState } from "react";
import { startJob } from "../api/client";
import type { JobDTO } from "../api/client";
import { FormShell } from "../components/FormShell";
import { JobDetailPanel } from "../components/JobDetailPanel";
import { MaskedTextarea } from "../components/MaskedTextarea";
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
  // bip85 seed-material alternatives to the inline mnemonic: a server-side
  // mnemonic file path (resolved within allowed roots) or a raw parent seed
  // hex (SECRET_KEY-matched via |seed → registry-masked).
  const [mnemonicFile, setMnemonicFile] = useState("");
  const [seedHex, setSeedHex] = useState("");
  const [apps, setApps] = useState("");
  const [indices, setIndices] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const isRepair = mode === "wif-repair" || mode === "xprv-repair";
  const maxUnknownNum = Number.parseInt(maxUnknown, 10);
  const bip85Seed =
    mnemonic.trim().length > 0 || mnemonicFile.trim().length > 0 || seedHex.trim().length > 0;
  // seedHex vs the mnemonic family (inline or file) is a hard collision — the
  // CLI fails the job "not both". mnemonic + mnemonicFile together is FINE
  // (the server resolver direct-wins), so it is not part of the conflict.
  const bip85Conflict =
    seedHex.trim().length > 0 && (mnemonic.trim().length > 0 || mnemonicFile.trim().length > 0);
  const canSubmit =
    (isRepair && privkey.trim().length > 0 && Number.isFinite(maxUnknownNum) && maxUnknownNum >= 1) ||
    (mode === "nonce-reuse" && signatures.trim().length > 0) ||
    (mode === "bip85" && bip85Seed && !bip85Conflict);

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
        // bip85 seed material: the adapter accepts mnemonic, mnemonicFile or
        // seedHex (any one satisfies the mode check server-side).
        if (mnemonic.trim().length > 0) params.mnemonic = mnemonic.trim();
        if (mnemonicFile.trim().length > 0) params.mnemonicFile = mnemonicFile.trim();
        if (seedHex.trim().length > 0) params.seedHex = seedHex.trim();
        if (apps.trim().length > 0) params.apps = apps.trim();
        if (indices.trim().length > 0) params.indices = indices.trim();
      }
      const { job } = await startJob("key-forensics", params);
      onStarted(job);
      setPrivkey("");
      setMnemonic("");
      setMnemonicFile("");
      setSeedHex("");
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
      submitDisabled={mode === "bip85" && bip85Conflict}
      onSubmit={() => void submit()}
    >
      <div className="space-y-1">
        <label htmlFor="kf-mode" className="text-sm text-slate-400">mode:</label>
        <select
          id="kf-mode"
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
            <label htmlFor="kf-privkey" className="text-sm text-slate-400">damaged key material (WIF or xprv):</label>
            <MaskedTextarea id="kf-privkey" value={privkey} onChange={setPrivkey} placeholder="damaged WIF / xprv / hex" />
          </div>
          <div className="space-y-1">
            <label htmlFor="kf-max-unknown" className="text-sm text-slate-400">maxUnknown (mask-count cap):</label>
            <input
              id="kf-max-unknown"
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
            <label htmlFor="kf-signatures" className="text-sm text-slate-400">signatures file (server-side absolute path):</label>
            <input
              id="kf-signatures"
              className={inputCls}
              placeholder="/path/to/signatures"
              value={signatures}
              onChange={(e) => setSignatures(e.target.value)}
            />
            <div className="text-xs text-slate-400">resolved within the server's allowed roots</div>
          </div>
          <div className="space-y-1">
            <label htmlFor="kf-pubkey" className="text-sm text-slate-400">pubkey (optional, 66/130-hex — for verification):</label>
            <input
              id="kf-pubkey"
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
            <label htmlFor="kf-mnemonic" className="text-sm text-slate-400">parent mnemonic (BIP-39):</label>
            <MaskedTextarea id="kf-mnemonic" value={mnemonic} onChange={setMnemonic} placeholder="word1 word2 … word12/18/24" />
          </div>
          <div className="space-y-1">
            <label htmlFor="kf-mnemonic-file" className="text-sm text-slate-400">mnemonic file (optional):</label>
            <input
              id="kf-mnemonic-file"
              className={inputCls}
              placeholder="/path/to/mnemonic.json"
              value={mnemonicFile}
              onChange={(e) => setMnemonicFile(e.target.value)}
            />
            <div className="text-xs text-slate-400">server-side path to a JSON answers/mnemonic file under the allowed roots</div>
          </div>
          <div className="space-y-1">
            <label htmlFor="kf-seed-hex" className="text-sm text-slate-400">seed hex (optional):</label>
            <MaskedTextarea id="kf-seed-hex" value={seedHex} onChange={setSeedHex} placeholder="raw parent seed hex" />
            <div className="text-xs text-slate-400">raw parent seed hex (alternative to mnemonic)</div>
          </div>
          {bip85Conflict && (
            <div className="text-xs text-amber-500 border border-amber-700 rounded px-2 py-1">
              seed hex and the mnemonic / mnemonic-file fields are alternatives — the CLI fails the job when both are given; clear one.
            </div>
          )}
          <div className="space-y-1">
            <label htmlFor="kf-apps" className="text-sm text-slate-400">apps (comma-separated BIP-85 app numbers):</label>
            <input
              id="kf-apps"
              className={inputCls}
              placeholder="blank = CLI default (2,32,39,128169)"
              value={apps}
              onChange={(e) => setApps(e.target.value)}
            />
          </div>
          <div className="space-y-1">
            <label htmlFor="kf-indices" className="text-sm text-slate-400">indices (index spec):</label>
            <input
              id="kf-indices"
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
          {/* Conflict case: the amber warning above carries the message. */}
          {mode === "bip85" && !bip85Seed && "a mnemonic, mnemonic file path or seed hex is required"}
        </div>
      )}
    </FormShell>
  );
}

/**
 * Key-forensics page: launcher with a mode select (wif-repair / xprv-repair /
 * nonce-reuse / bip85) switching the form — repair modes take masked damaged
 * key material (wire name `privkey`) + maxUnknown (default 2, server clamps
 * 1..4) + an enumerate-all toggle and show the synchronous-repair warning;
 * nonce-reuse takes a signatures file path + optional pubkey; bip85 takes the
 * parent mnemonic OR a mnemonic file path / raw seed hex (M4 T4 exposures —
 * wire params mnemonicFile/seedHex, any one satisfies the adapter's mode
 * check) + apps/indices (blank = CLI defaults). Then the shared
 * JobDetailPanel (M4 T3) — SSE live status, NO cancel (no engine cancel seam;
 * repair runs run to completion once started, the maxUnknown cap bounds the
 * work; nonce-reuse/bip85 are fast <1s), and on terminal status the engine
 * note plus a SecretField reveal for the recovered key material (names come
 * from the server).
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
          {error !== null && <div role="alert" className="text-sm text-red-400">{error}</div>}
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
          <JobDetailPanel jobId={selected} onDone={onDone} />
        )}
      </div>
    </div>
  );
}
