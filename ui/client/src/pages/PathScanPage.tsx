import { useState } from "react";
import { postPathScan } from "../api/client";
import type { PathScanResultDTO } from "../api/client";
import { FormShell } from "../components/FormShell";
import { MaskedTextarea } from "../components/MaskedTextarea";

type Coin = "btc" | "eth" | "cosmos" | "sol" | "all";

function CopyButton({ text }: { text: string }) {
  const [copied, setCopied] = useState(false);
  return (
    <button
      type="button"
      className="px-2 py-0.5 text-xs border rounded hover:bg-neutral-800 shrink-0"
      onClick={() => { void navigator.clipboard.writeText(text); setCopied(true); setTimeout(() => setCopied(false), 1500); }}
    >
      {copied ? "copied" : "copy"}
    </button>
  );
}

interface ScanResponse {
  result: PathScanResultDTO;
  depth: number;
}

/**
 * Path-scan page (sync, IdentifyPage pattern): masked mnemonic + optional
 * masked passphrase posted to /api/sync/path-scan with a coin select (default
 * all) and depth (default 5; the server silently clamps to 1..20 and the
 * response echoes the EFFECTIVE depth — shown here so the operator sees what
 * ran). Derived addresses are NOT secret: results render as per-group tables
 * (path → address) with copy-per-row. The response's reportLines carry ANSI
 * escapes from the CLI report and are deliberately NOT rendered. Secrets
 * (mnemonic/passphrase) are request-body secrets: React state only, cleared
 * after a successful scan.
 */
export function PathScanPage() {
  const [mnemonic, setMnemonic] = useState("");
  const [passphrase, setPassphrase] = useState("");
  const [coin, setCoin] = useState<Coin>("all");
  const [depth, setDepth] = useState("5");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [scan, setScan] = useState<ScanResponse | null>(null);

  const canSubmit = mnemonic.trim().length > 0;

  const submit = async () => {
    setBusy(true);
    setError(null);
    setScan(null);
    try {
      const res = await postPathScan({
        mnemonic: mnemonic.trim(),
        ...(passphrase.trim().length > 0 ? { passphrase: passphrase.trim() } : {}),
        coin,
        // Blank/garbage depth falls back to the server default (5) instead of
        // a 400 — the server clamps any finite value into 1..20 anyway.
        ...(Number.isFinite(Number.parseInt(depth, 10)) ? { depth: Number.parseInt(depth, 10) } : {}),
      });
      setScan(res);
      // Secrets cleared post-launch: the response no longer needs them in state.
      setMnemonic("");
      setPassphrase("");
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e));
    } finally {
      setBusy(false);
    }
  };

  const result = scan?.result;

  return (
    <div className="space-y-6 p-4 max-w-3xl">
      <FormShell
        title="Scan derivation paths"
        error={error}
        submitLabel={busy ? "scanning…" : "scan paths"}
        onSubmit={() => void submit()}
      >
        <div className="space-y-1">
          <label htmlFor="ps-mnemonic" className="text-sm text-slate-400">mnemonic (the correct BIP-39 seed phrase):</label>
          <MaskedTextarea
            id="ps-mnemonic"
            value={mnemonic}
            onChange={setMnemonic}
            placeholder="word1 word2 … word12/18/24"
          />
        </div>
        <div className="space-y-1">
          <label htmlFor="ps-passphrase" className="text-sm text-slate-400">passphrase (25th word, optional):</label>
          <MaskedTextarea
            id="ps-passphrase"
            value={passphrase}
            onChange={setPassphrase}
            placeholder="(blank = no passphrase)"
            rows={1}
          />
        </div>
        <div className="space-y-1">
          <label htmlFor="ps-coin" className="text-sm text-slate-400">coin:</label>
          <select
            id="ps-coin"
            className="w-full bg-neutral-900 border border-neutral-700 rounded px-2 py-1 text-sm"
            value={coin}
            onChange={(e) => setCoin(e.target.value as Coin)}
          >
            <option value="all">all</option>
            <option value="btc">btc</option>
            <option value="eth">eth</option>
            <option value="cosmos">cosmos</option>
            <option value="sol">sol</option>
          </select>
        </div>
        <div className="space-y-1">
          <label htmlFor="ps-depth" className="text-sm text-slate-400">depth (address indices per path):</label>
          <input
            id="ps-depth"
            className="w-full bg-neutral-900 border border-neutral-700 rounded px-2 py-1 text-sm font-mono"
            type="number"
            min={1}
            max={20}
            value={depth}
            onChange={(e) => setDepth(e.target.value)}
          />
          <div className="text-xs text-slate-400">default 5 — the server clamps into 1..20 and the result echoes the effective depth</div>
        </div>
        {!canSubmit && <div className="text-xs text-slate-400">mnemonic is required</div>}
      </FormShell>

      {result !== undefined && (
        <section className="space-y-3 border border-neutral-700 rounded p-3">
          {/* The sync DTO signals failure inline (ok:false + error), not via
              HTTP status — surface it before the group tables. */}
          {result.ok === false && (
            <div role="alert" className="text-sm text-red-400 font-mono">{result.error ?? "path-scan failed"}</div>
          )}
          <div className="text-sm font-mono">effective depth: {scan?.depth}</div>
          {result.ok && result.groups.map((g) => (
            <div key={`${g.coin}:${g.scheme}`} className="space-y-1">
              <div className="text-sm font-semibold">{g.coin.toUpperCase()} — {g.scheme}</div>
              <table className="w-full text-xs font-mono border border-neutral-800 rounded">
                <tbody className="divide-y divide-neutral-800">
                  {g.addresses.map((a) => (
                    <tr key={a.path}>
                      <td className="px-2 py-1 text-slate-400 align-top whitespace-nowrap">{a.path}</td>
                      <td className="px-2 py-1 break-all">{a.address}</td>
                      <td className="px-2 py-1 align-top"><CopyButton text={a.address} /></td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          ))}
        </section>
      )}
    </div>
  );
}
