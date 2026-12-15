import { useState } from "react";
import { postSolana } from "../api/client";
import type { SolanaResultDTO } from "../api/client";
import { FormShell } from "../components/FormShell";
import { SecretField } from "../components/SecretField";

interface SolanaResponse {
  result: SolanaResultDTO;
  secrets: { name: "privateKey"; value: string }[];
}

/**
 * Solana page (sync, DecryptPage pattern): a single keypair input posted to
 * /api/sync/solana. The server heuristic decides: an existing file under the
 * allowed roots is read as a PATH (the recommended form — the secret stays off
 * argv); anything else is parsed as a LITERAL base58/base64 keypair (the form
 * body keeps literals off ps aux). The response is no-store and may carry the
 * privateKey inline in `secrets`, so the input and result live in React state
 * only. Result card: address (non-secret, display + copy), a SecretField
 * reveal for the privateKey when the server returned one, and the written
 * keypair.json path when --out wrote one. The input is cleared after a
 * successful scan (a pasted literal is a request-body secret).
 */
export function SolanaPage() {
  const [keypair, setKeypair] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [scan, setScan] = useState<SolanaResponse | null>(null);
  const [copied, setCopied] = useState(false);

  const canSubmit = keypair.trim().length > 0;

  const submit = async () => {
    setBusy(true);
    setError(null);
    setScan(null);
    try {
      const res = await postSolana({ keypair: keypair.trim() });
      setScan(res);
      setKeypair("");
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
        title="Import Solana keypair"
        error={error}
        submitLabel={busy ? "importing…" : "import"}
        onSubmit={() => void submit()}
      >
        <div className="space-y-1">
          <div className="text-sm text-slate-400">keypair:</div>
          <input
            className="w-full bg-neutral-900 border border-neutral-700 rounded px-2 py-1 text-sm font-mono"
            placeholder="/path/to/keypair.json — or paste a literal base58/base64 keypair"
            value={keypair}
            onChange={(e) => setKeypair(e.target.value)}
          />
          <div className="text-xs text-slate-400">
            file path (under the server's allowed roots) is preferred — it keeps the secret off argv;
            a pasted literal works too (the form body keeps literals off ps aux)
          </div>
        </div>
        {!canSubmit && <div className="text-xs text-slate-400">keypair path or literal is required</div>}
      </FormShell>

      {result !== undefined && (
        <section className="space-y-3 border border-neutral-700 rounded p-3">
          {/* The sync DTO signals failure inline (ok:false + error), not via
              HTTP status — surface it before the keypair details. */}
          {result.ok === false && (
            <div className="text-sm text-red-400 font-mono">{result.error ?? "solana import failed"}</div>
          )}
          <div className="flex items-center gap-2 text-sm font-mono">
            <span className="text-slate-400">address:</span>
            <span className="break-all">{result.address ?? "—"}</span>
            {result.address !== null && (
              <button
                type="button"
                className="px-2 py-0.5 text-xs border rounded hover:bg-neutral-800 shrink-0"
                onClick={() => { void navigator.clipboard.writeText(result.address ?? ""); setCopied(true); setTimeout(() => setCopied(false), 1500); }}
              >
                {copied ? "copied" : "copy"}
              </button>
            )}
          </div>
          {scan !== null && scan.secrets.length > 0 && (
            <div className="space-y-1">
              {scan.secrets.map((s) => (
                <SecretField key={s.name} name={s.name} value={s.value} />
              ))}
            </div>
          )}
          {result.written !== null && (
            <div className="text-sm font-mono">
              <span className="text-slate-400">written: </span>
              <span className="break-all">{result.written}</span>
            </div>
          )}
        </section>
      )}
    </div>
  );
}
