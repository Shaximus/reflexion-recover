import { useState } from "react";

export function SecretField({ name, value }: { name: string; value: string }) {
  const [revealed, setRevealed] = useState(false);
  const [copied, setCopied] = useState(false);
  return (
    <div className="flex items-center gap-2 font-mono text-sm">
      <span className="text-slate-400">{name}:</span>
      <span>{revealed ? value : "•".repeat(Math.min(value.length, 32))}</span>
      <button className="px-2 py-0.5 text-xs border rounded" onClick={() => setRevealed((r) => !r)}>
        {revealed ? "hide" : "reveal"}
      </button>
      <button
        className="px-2 py-0.5 text-xs border rounded"
        onClick={() => { void navigator.clipboard.writeText(value); setCopied(true); setTimeout(() => setCopied(false), 1500); }}
      >
        {copied ? "copied" : "copy"}
      </button>
    </div>
  );
}
