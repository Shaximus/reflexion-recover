import { useEffect, useState } from "react";
import { getHealth, postReport } from "../api/client";
import type { ReportInputDTO, ReportResultDTO } from "../api/client";
import { FormShell } from "../components/FormShell";

/**
 * Report page: builds a session report via POST /api/sync/report. The
 * markdown is the deliverable, rendered verbatim in a scrollable <pre> — no
 * markdown rendering library in M2 (styling arrives in M4). Download is a
 * client-side Blob save of the markdown, always named report-<timestamp>.md;
 * a server-side PDF (when produced) lands in the session directory.
 */
export function ReportPage() {
  const [sessionDir, setSessionDir] = useState("");
  const [defaultDir, setDefaultDir] = useState<string | null>(null);
  const [format, setFormat] = useState<"md" | "pdf">("md");
  const [protectionPassword, setProtectionPassword] = useState("");
  const [walletType, setWalletType] = useState("");
  const [verifiedAddress, setVerifiedAddress] = useState("");
  const [status, setStatus] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [result, setResult] = useState<ReportResultDTO | null>(null);

  useEffect(() => {
    let cancelled = false;
    getHealth()
      .then((h) => { if (!cancelled) setDefaultDir(h.sessionDir); })
      .catch(() => { /* health unavailable: the default hint stays hidden */ });
    return () => { cancelled = true; };
  }, []);

  const submit = async () => {
    setBusy(true);
    setError(null);
    setResult(null);
    const input: ReportInputDTO = { format };
    if (sessionDir.trim().length > 0) input.sessionDir = sessionDir.trim();
    if (protectionPassword.length > 0) input.protectionPassword = protectionPassword;
    if (walletType.trim().length > 0) input.walletType = walletType.trim();
    if (verifiedAddress.trim().length > 0) input.verifiedAddress = verifiedAddress.trim();
    if (status !== "") input.status = status as ReportInputDTO["status"];
    try {
      const res = await postReport(input);
      setResult(res);
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e));
    } finally {
      setBusy(false);
    }
  };

  // The API response always carries markdown only. A PDF, when the server can
  // produce one, is written to the session dir server-side — so the download
  // button always saves .md rather than handing out markdown wearing a .pdf hat.
  const download = () => {
    if (result === null) return;
    const blob = new Blob([result.markdown], { type: "text/markdown" });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = `report-${new Date().toISOString().replace(/[:.]/g, "-")}.md`;
    a.click();
    URL.revokeObjectURL(url);
  };

  const inputCls = "w-full bg-neutral-900 border border-neutral-700 rounded px-2 py-1 text-sm font-mono";
  return (
    <div className="space-y-6 p-4 max-w-3xl">
      <FormShell
        title="Generate report"
        error={error}
        submitLabel={busy ? "generating…" : "generate report"}
        onSubmit={() => void submit()}
      >
        <div className="space-y-1">
          <label htmlFor="rp-session-dir" className="text-sm text-slate-400">session directory:</label>
          <input
            id="rp-session-dir"
            className={inputCls}
            placeholder={defaultDir ?? "/path/to/session/dir"}
            value={sessionDir}
            onChange={(e) => setSessionDir(e.target.value)}
          />
          {defaultDir !== null && (
            <div className="text-xs text-slate-400">server default: <span className="font-mono">{defaultDir}</span> (blank uses it)</div>
          )}
        </div>
        <div className="space-y-1">
          <label htmlFor="rp-format" className="text-sm text-slate-400">format:</label>
          <select
            id="rp-format"
            className="w-full bg-neutral-900 border border-neutral-700 rounded px-2 py-1 text-sm"
            value={format}
            onChange={(e) => setFormat(e.target.value === "pdf" ? "pdf" : "md")}
          >
            <option value="md">markdown (.md)</option>
            <option value="pdf">pdf (.pdf)</option>
          </select>
          <div className="text-xs text-slate-400">
            a pdf request converts server-side; the resulting pdf (when produced) is written to the session directory — the download button always saves markdown (.md)
          </div>
        </div>
        <div className="space-y-1">
          <label htmlFor="rp-protection-password" className="text-sm text-slate-400">protection password (optional):</label>
          <input
            id="rp-protection-password"
            className={inputCls}
            type="password"
            placeholder="seals the report"
            value={protectionPassword}
            onChange={(e) => setProtectionPassword(e.target.value)}
          />
          <div className="text-xs text-slate-400">
            seals recovered credentials into the report; leave blank for an unsealed report
          </div>
        </div>
        <div className="space-y-1">
          <label htmlFor="rp-wallet-type" className="text-sm text-slate-400">wallet type (optional metadata):</label>
          <input
            id="rp-wallet-type"
            className={inputCls}
            placeholder="e.g. keplr"
            value={walletType}
            onChange={(e) => setWalletType(e.target.value)}
          />
        </div>
        <div className="space-y-1">
          <label htmlFor="rp-verified-address" className="text-sm text-slate-400">verified address (optional metadata):</label>
          <input
            id="rp-verified-address"
            className={inputCls}
            placeholder="cosmos1…"
            value={verifiedAddress}
            onChange={(e) => setVerifiedAddress(e.target.value)}
          />
        </div>
        <div className="space-y-1">
          <label htmlFor="rp-status" className="text-sm text-slate-400">status (optional metadata):</label>
          <select
            id="rp-status"
            className="w-full bg-neutral-900 border border-neutral-700 rounded px-2 py-1 text-sm"
            value={status}
            onChange={(e) => setStatus(e.target.value)}
          >
            <option value="">(unspecified)</option>
            <option value="recovered">recovered</option>
            <option value="not_recovered">not recovered</option>
            <option value="in_progress">in progress</option>
          </select>
        </div>
      </FormShell>

      {result !== null && (
        <section className="space-y-3 border border-neutral-700 rounded p-3">
          <div className="flex items-center gap-2">
            <h3 className="text-sm font-semibold text-emerald-400">report generated ({result.format})</h3>
            <button className="px-2 py-0.5 text-xs border rounded hover:bg-neutral-800" onClick={download}>
              download
            </button>
          </div>
          {/* M2: raw markdown in a scrollable <pre> — no rendering library (YAGNI; M4 styling). */}
          <pre className="bg-neutral-900 border border-neutral-800 rounded p-2 text-xs font-mono overflow-auto max-h-96 whitespace-pre-wrap break-all">{result.markdown}</pre>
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
