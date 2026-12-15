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
  onSubmit,
  children,
}: {
  title?: string;
  error?: string | null;
  submitLabel?: string;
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
            className="px-3 py-1 text-sm rounded bg-emerald-700 hover:bg-emerald-600"
          >
            {submitLabel}
          </button>
        </div>
      )}
    </form>
  );
}
