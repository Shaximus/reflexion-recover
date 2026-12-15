import type { ReactNode } from "react";

/**
 * Minimal form scaffold for the pipeline pages: optional section title,
 * children fields, error banner, submit row. Layout only — no fetch,
 * validation, or state logic lives here.
 */
export function FormShell({
  title,
  error,
  submitLabel,
  submitDisabled,
  onSubmit,
  children,
}: {
  title?: string;
  error?: string | null;
  submitLabel?: string;
  submitDisabled?: boolean;
  onSubmit?: () => void;
  children: ReactNode;
}) {
  return (
    <form
      className="space-y-3"
      onSubmit={(e) => { e.preventDefault(); onSubmit?.(); }}
    >
      {title !== undefined && <h2 className="text-lg font-semibold">{title}</h2>}
      {children}
      {error != null && <div role="alert" className="text-sm text-red-400">{error}</div>}
      {submitLabel !== undefined && onSubmit !== undefined && (
        <div className="flex gap-2">
          <button
            type="submit"
            disabled={submitDisabled}
            className="px-3 py-1 text-sm rounded bg-emerald-700 hover:bg-emerald-600 disabled:opacity-50"
          >
            {submitLabel}
          </button>
        </div>
      )}
    </form>
  );
}
