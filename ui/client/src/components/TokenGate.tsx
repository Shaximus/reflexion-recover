import { useState } from "react";
import { setToken } from "../api/client";

/**
 * M4 T2 token gate: shown when the server answers 401 (non-loopback
 * deployment with a configured token). The operator pastes the token once;
 * it is stored in sessionStorage and the page reloads so every in-flight
 * fetch (manifest, SSE streams) re-runs with the token attached.
 */
export function TokenGate() {
  const [value, setValue] = useState("");
  const [error, setError] = useState<string | null>(null);

  const submit = (e: React.FormEvent) => {
    e.preventDefault();
    const token = value.trim();
    if (token === "") {
      setError("Token cannot be empty");
      return;
    }
    setToken(token);
    window.location.reload();
  };

  return (
    <div className="min-h-screen bg-neutral-950 text-slate-100 flex items-center justify-center p-6">
      <form onSubmit={submit} className="w-full max-w-sm space-y-3">
        <h1 className="text-lg font-semibold">reflexion-recover — token required</h1>
        <p className="text-sm text-slate-400">
          This server is exposed beyond localhost and requires the access token.
          It is stored for this browser session only.
        </p>
        <input
          type="password"
          value={value}
          onChange={(e) => { setValue(e.target.value); setError(null); }}
          placeholder="Access token"
          aria-label="Access token"
          autoFocus
          className="w-full px-3 py-2 rounded bg-neutral-900 border border-neutral-700 text-sm focus:outline-none focus:border-neutral-500"
        />
        {error !== null && <p role="alert" className="text-xs text-red-400">{error}</p>}
        <button
          type="submit"
          className="px-4 py-2 rounded bg-neutral-800 hover:bg-neutral-700 text-sm"
        >
          Unlock
        </button>
      </form>
    </div>
  );
}
