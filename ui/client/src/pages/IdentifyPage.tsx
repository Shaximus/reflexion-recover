import { useState } from "react";
import { postIdentify } from "../api/client";
import type { IdentifyResultDTO } from "../api/client";
import { FormShell } from "../components/FormShell";

function Badge({ on, onLabel, offLabel }: { on: boolean; onLabel: string; offLabel: string }) {
  return (
    <span className={`px-2 py-0.5 text-xs rounded ${on ? "bg-emerald-600" : "bg-slate-700"}`}>
      {on ? onLabel : offLabel}
    </span>
  );
}

/**
 * Identify page: single file-path field; submit posts to /api/sync/identify
 * and renders the detection result — badges for detection/plugin availability,
 * confidence as a percentage, version, redacted params JSON, and report lines.
 */
export function IdentifyPage() {
  const [file, setFile] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [result, setResult] = useState<IdentifyResultDTO | null>(null);

  const submit = async () => {
    setBusy(true);
    setError(null);
    setResult(null);
    try {
      const { result: res } = await postIdentify(file.trim());
      setResult(res);
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e));
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className="space-y-6 p-4 max-w-3xl">
      <FormShell
        title="Identify wallet file"
        error={error}
        submitLabel={busy ? "identifying…" : "identify"}
        onSubmit={() => void submit()}
      >
        <div className="space-y-1">
          <input
            className="w-full bg-neutral-900 border border-neutral-700 rounded px-2 py-1 text-sm font-mono"
            placeholder="/path/to/wallet/file"
            aria-label="wallet file"
            value={file}
            onChange={(e) => setFile(e.target.value)}
          />
          <div className="text-xs text-slate-400">server-side absolute path (must be under the server's allowed roots)</div>
        </div>
      </FormShell>

      {result !== null && (
        <section className="space-y-3 border border-neutral-700 rounded p-3">
          {/* The sync DTO signals failure inline (ok:false + error), not via
              HTTP status — surface it before the detection details. */}
          {result.ok === false && (
            <div role="alert" className="text-sm text-red-400 font-mono">{result.error ?? "identify failed"}</div>
          )}
          <div className="flex flex-wrap items-center gap-2 text-sm">
            <Badge on={result.detected} onLabel="detected" offLabel="not detected" />
            <span className="font-mono">{result.type}</span>
            <span className="text-slate-400">confidence: {Math.round(result.confidence * 100)}%</span>
            <Badge on={result.pluginAvailable} onLabel="plugin available" offLabel="no plugin" />
          </div>
          <div className="text-sm font-mono space-y-0.5">
            <div>version: {result.version ?? "—"}</div>
          </div>
          <div className="space-y-1">
            <div className="text-xs text-slate-400">redacted params:</div>
            <pre className="bg-neutral-900 border border-neutral-800 rounded p-2 text-xs font-mono overflow-x-auto">{JSON.stringify(result.redactedParams, null, 2)}</pre>
          </div>
          {result.reportLines.length > 0 && (
            <div className="space-y-1">
              <div className="text-xs text-slate-400">report:</div>
              <pre className="bg-neutral-900 border border-neutral-800 rounded p-2 text-xs font-mono whitespace-pre-wrap break-all">{result.reportLines.join("\n")}</pre>
            </div>
          )}
        </section>
      )}
    </div>
  );
}
