import { useCallback, useEffect, useState } from "react";
import type { CSSProperties } from "react";
import { listFs, readFsFile } from "../api/client";
import type { FsEntryDTO, FsFileDTO } from "../api/client";

function humanBytes(n: number): string {
  const units = ["B", "KB", "MB", "GB", "TB"];
  let v = n;
  let i = 0;
  while (v >= 1024 && i < units.length - 1) { v /= 1024; i += 1; }
  return `${i === 0 ? v : v.toFixed(1)} ${units[i] ?? ""}`.trim();
}

/**
 * Browse a job outputDir (artifacts/forensics secret-file convention) via
 * GET /api/fs and view a file's text via GET /api/fs/file. Directories are
 * clickable (drill in, "up" returns to the starting dir); files open a viewer.
 *
 * Viewer masking: carved files are bare secrets, so content renders MASKED by
 * default via CSS text-security with a show/hide toggle — the same technique
 * as MaskedTextarea, NOT SecretField (whose dot-mask + copy affordance is
 * built for single-value secrets, not multi-line file bodies). Oversized
 * files (server caps at the first 1 MB) show a truncation notice.
 */
export function OutputDirBrowser({ dir }: { dir: string }) {
  const [currentPath, setCurrentPath] = useState(dir);
  const [entries, setEntries] = useState<FsEntryDTO[] | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [openFile, setOpenFile] = useState<string | null>(null);
  const [file, setFile] = useState<FsFileDTO | null>(null);
  const [fileShown, setFileShown] = useState(false);
  const [fileBusy, setFileBusy] = useState(false);

  const loadDir = useCallback((path: string) => {
    setError(null);
    setEntries(null);
    listFs(path)
      .then((res) => { setCurrentPath(res.path); setEntries(res.entries); })
      .catch((e) => setError(e instanceof Error ? e.message : String(e)));
  }, []);

  useEffect(() => { loadDir(dir); }, [dir, loadDir]);

  const open = (path: string) => {
    setOpenFile(path);
    setFile(null);
    setFileShown(false);
    setFileBusy(true);
    setError(null);
    readFsFile(path)
      .then((f) => setFile(f))
      .catch((e) => setError(e instanceof Error ? e.message : String(e)))
      .finally(() => setFileBusy(false));
  };

  return (
    <div className="space-y-2">
      <div className="flex items-center gap-2">
        <span className="text-xs text-slate-400">output files:</span>
        <span className="text-xs text-slate-400 font-mono break-all">{currentPath}</span>
        {currentPath !== dir && (
          <button
            type="button"
            className="px-2 py-0.5 text-xs border rounded hover:bg-neutral-800"
            onClick={() => loadDir(dir)}
          >
            up
          </button>
        )}
      </div>
      {error !== null && <div role="alert" className="text-sm text-red-400">{error}</div>}
      {entries === null ? (
        <div className="text-sm text-slate-400">loading…</div>
      ) : entries.length === 0 ? (
        <div className="text-sm text-slate-400">(empty — the scan/carve wrote no files here)</div>
      ) : (
        <ul className="max-h-64 overflow-auto border border-neutral-800 rounded bg-neutral-900 divide-y divide-neutral-800">
          {entries.map((e) => (
            <li key={e.path} className="flex items-center justify-between gap-2 px-2 py-1 text-xs font-mono">
              {e.kind === "dir" ? (
                <button className="break-all text-left text-emerald-400 hover:underline" onClick={() => loadDir(e.path)}>
                  {e.name}/
                </button>
              ) : (
                <button
                  className={`break-all text-left ${openFile === e.path ? "text-emerald-400" : "hover:underline"}`}
                  onClick={() => open(e.path)}
                >
                  {e.name}
                </button>
              )}
              {e.kind === "file" && <span className="text-slate-400 shrink-0">{humanBytes(e.size)}</span>}
            </li>
          ))}
        </ul>
      )}

      {openFile !== null && (
        <section className="space-y-1 border border-neutral-800 rounded p-2">
          <div className="flex items-center gap-2">
            <span className="text-xs text-slate-400 font-mono break-all">{openFile}</span>
            {file !== null && <span className="text-xs text-slate-400 shrink-0">{humanBytes(file.sizeBytes)}</span>}
            <button
              type="button"
              className="ml-auto px-2 py-0.5 text-xs border rounded hover:bg-neutral-800"
              onClick={() => { setOpenFile(null); setFile(null); }}
            >
              close
            </button>
          </div>
          {fileBusy && <div className="text-sm text-slate-400">loading…</div>}
          {file !== null && (
            <>
              {file.truncated && (
                <div className="text-xs text-amber-500">
                  file is {humanBytes(file.sizeBytes)} — showing only the first {humanBytes(1024 * 1024)}
                </div>
              )}
              <pre
                className="bg-neutral-950 border border-neutral-800 rounded p-2 text-xs font-mono whitespace-pre-wrap break-all max-h-64 overflow-auto"
                // Same WebkitTextSecurity trick as MaskedTextarea (valid CSS,
                // missing from this @types/react version's CSSProperties).
                style={fileShown ? undefined : ({ WebkitTextSecurity: "disc" } as CSSProperties)}
              >
                {file.content}
              </pre>
              <button
                type="button"
                className="px-2 py-0.5 text-xs border rounded hover:bg-neutral-800"
                onClick={() => setFileShown((s) => !s)}
              >
                {fileShown ? "hide" : "reveal"}
              </button>
            </>
          )}
        </section>
      )}
    </div>
  );
}
