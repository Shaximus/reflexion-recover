import { useState } from "react";
import { postDecrypt } from "../api/client";
import type { DecryptSyncDTO } from "../api/client";
import { FormShell } from "../components/FormShell";
import { SecretField } from "../components/SecretField";

function Badge({ on, onLabel, offLabel }: { on: boolean; onLabel: string; offLabel: string }) {
  return (
    <span className={`px-2 py-0.5 text-xs rounded ${on ? "bg-emerald-600" : "bg-slate-700"}`}>
      {on ? onLabel : offLabel}
    </span>
  );
}

/**
 * Decrypt page: wallet file + password (+ optional expected address) posted
 * to /api/sync/decrypt. The response arrives with Cache-Control: no-store and
 * may carry the recovered mnemonic inline in `secrets`, so the password and
 * result live in React state only — never persisted anywhere (no localStorage,
 * no URL, no registry write). Result card: ok/confirmed/status/verified
 * badges, verification details, address, and a SecretField reveal for the
 * mnemonic when the server returns it.
 */
export function DecryptPage() {
  const [walletFile, setWalletFile] = useState("");
  // Request-body secret: typed/pasted by the operator, React state only.
  const [password, setPassword] = useState("");
  const [showPassword, setShowPassword] = useState(false);
  const [expectedAddress, setExpectedAddress] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [result, setResult] = useState<DecryptSyncDTO | null>(null);

  const canSubmit = walletFile.trim().length > 0;

  const submit = async () => {
    setBusy(true);
    setError(null);
    setResult(null);
    try {
      const res = await postDecrypt({
        walletFile: walletFile.trim(),
        password,
        ...(expectedAddress.trim().length > 0 ? { expectedAddress: expectedAddress.trim() } : {}),
      });
      setResult(res);
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e));
    } finally {
      setBusy(false);
    }
  };

  const inputCls = "w-full bg-neutral-900 border border-neutral-700 rounded px-2 py-1 text-sm font-mono";
  return (
    <div className="space-y-6 p-4 max-w-3xl">
      <FormShell
        title="Decrypt wallet"
        error={error}
        submitLabel={busy ? "decrypting…" : "decrypt"}
        onSubmit={() => void submit()}
      >
        <div className="space-y-1">
          <label htmlFor="decrypt-wallet-file" className="text-sm text-slate-400">wallet file (server-side absolute path):</label>
          <input
            id="decrypt-wallet-file"
            className={inputCls}
            placeholder="/path/to/wallet/file"
            value={walletFile}
            onChange={(e) => setWalletFile(e.target.value)}
          />
        </div>
        <div className="space-y-1">
          <label htmlFor="decrypt-password" className="text-sm text-slate-400">password:</label>
          <div className="flex gap-2">
            <input
              id="decrypt-password"
              className={`${inputCls} flex-1`}
              type={showPassword ? "text" : "password"}
              value={password}
              onChange={(e) => setPassword(e.target.value)}
            />
            <button
              type="button"
              className="px-2 py-0.5 text-xs border rounded hover:bg-neutral-800 shrink-0 self-center"
              onClick={() => setShowPassword((s) => !s)}
            >
              {showPassword ? "hide" : "show"}
            </button>
          </div>
        </div>
        <div className="space-y-1">
          <label htmlFor="decrypt-expected-address" className="text-sm text-slate-400">expected address (optional):</label>
          <input
            id="decrypt-expected-address"
            className={inputCls}
            placeholder="verify the recovered key against this address"
            value={expectedAddress}
            onChange={(e) => setExpectedAddress(e.target.value)}
          />
        </div>
        {!canSubmit && <div className="text-xs text-slate-400">wallet file path is required</div>}
      </FormShell>

      {result !== null && (
        <section className="space-y-3 border border-neutral-700 rounded p-3">
          <div className="flex flex-wrap items-center gap-2 text-sm">
            <Badge on={result.result.ok} onLabel="ok" offLabel="not ok" />
            <Badge on={result.result.confirmed} onLabel="confirmed" offLabel="not confirmed" />
            <span className="px-2 py-0.5 text-xs rounded bg-slate-700 font-mono">{result.result.status}</span>
            <Badge on={result.result.verified} onLabel="verified" offLabel="unverified" />
          </div>
          <div className="text-sm font-mono space-y-0.5">
            <div>address: {result.result.address ?? "—"}</div>
            {result.result.verificationDetails !== "" && (
              <div className="text-slate-400 break-all">{result.result.verificationDetails}</div>
            )}
          </div>
          {result.secrets.some((s) => s.name === "mnemonic") && (
            <div className="space-y-1">
              {result.secrets
                .filter((s) => s.name === "mnemonic")
                .map((s) => (
                  <SecretField key={s.name} name={s.name} value={s.value} />
                ))}
            </div>
          )}
        </section>
      )}
    </div>
  );
}
