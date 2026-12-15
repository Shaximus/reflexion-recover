import { useState } from "react";
import type { CSSProperties } from "react";

/**
 * Textarea for request-body secrets (mnemonic, damaged key material): the
 * value lives in React state only — never persisted (no localStorage, no URL,
 * no registry write) — and the POST body travels with no-store semantics.
 * Masked by default via CSS text security; the show/hide toggle exists so the
 * operator can proofread a paste before starting a job. The optional `id`
 * pairs the textarea with a page-level <label htmlFor> (M4 a11y pass).
 */
export function MaskedTextarea({
  id,
  value,
  onChange,
  placeholder,
  rows = 3,
}: {
  id?: string;
  value: string;
  onChange: (v: string) => void;
  placeholder?: string;
  rows?: number;
}) {
  const [shown, setShown] = useState(false);
  return (
    <div className="space-y-1">
      <textarea
        id={id}
        className="w-full bg-neutral-900 border border-neutral-700 rounded px-2 py-1 text-sm font-mono"
        // WebkitTextSecurity is valid CSS but missing from this @types/react
        // version's CSSProperties — cast keeps the mask without an any-leak.
        style={shown ? undefined : ({ WebkitTextSecurity: "disc" } as CSSProperties)}
        rows={rows}
        placeholder={placeholder}
        value={value}
        onChange={(e) => onChange(e.target.value)}
      />
      <button
        type="button"
        className="px-2 py-0.5 text-xs border rounded hover:bg-neutral-800"
        onClick={() => setShown((s) => !s)}
      >
        {shown ? "hide" : "show"}
      </button>
    </div>
  );
}
