import { useEffect, useRef, useState } from "react";

export function SecretField({ name, value }: { name: string; value: string }) {
  const [revealed, setRevealed] = useState(false);
  const [copied, setCopied] = useState(false);
  // Nit fix (M4 T3): the copy-flash timer is cleared on unmount and before
  // each new copy — it can no longer fire setCopied on an unmounted tree or
  // cut short a second copy's flash.
  const timerRef = useRef<ReturnType<typeof setTimeout> | null>(null);
  useEffect(() => () => {
    if (timerRef.current !== null) clearTimeout(timerRef.current);
  }, []);
  return (
    <div className="flex items-center gap-2 font-mono text-sm">
      <span className="text-slate-400">{name}:</span>
      <span>{revealed ? value : "•".repeat(Math.min(value.length, 32))}</span>
      <button className="px-2 py-0.5 text-xs border rounded" onClick={() => setRevealed((r) => !r)}>
        {revealed ? "hide" : "reveal"}
      </button>
      <button
        className="px-2 py-0.5 text-xs border rounded"
        onClick={() => {
          if (timerRef.current !== null) clearTimeout(timerRef.current);
          void navigator.clipboard.writeText(value);
          setCopied(true);
          timerRef.current = setTimeout(() => setCopied(false), 1500);
        }}
      >
        {copied ? "copied" : "copy"}
      </button>
    </div>
  );
}
