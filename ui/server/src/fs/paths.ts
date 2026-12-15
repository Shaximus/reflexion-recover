import { mkdirSync, readdirSync, statSync, writeFileSync } from "node:fs";
import { isAbsolute, join, resolve, sep } from "node:path";

const MAX_UPLOAD_BYTES = 50 * 1024 * 1024;

export type ResolveResult =
  | { ok: true; path: string }
  | { ok: false; reason: string };

export function resolveWithinRoots(allowedRoots: string[], input: string): ResolveResult {
  if (input.trim().length === 0) return { ok: false, reason: "empty-path" };
  const first = allowedRoots[0];
  const resolved = resolve(isAbsolute(input) ? input : join(first ?? "/", input));
  const within = allowedRoots.some((r) => {
    const root = resolve(r);
    return resolved === root || resolved.startsWith(root + sep);
  });
  if (!within) return { ok: false, reason: "outside-roots" };
  return { ok: true, path: resolved };
}

export type ListResult =
  | { ok: true; path: string; entries: { name: string; path: string; kind: "dir" | "file"; size: number }[] }
  | { ok: false; reason: string };

export function listDir(path: string): ListResult {
  try {
    const entries = readdirSync(path, { withFileTypes: true })
      .map((e) => {
        const full = join(path, e.name);
        let size = 0;
        try { size = statSync(full).size; } catch { size = 0; }
        return { name: e.name, path: full, kind: (e.isDirectory() ? "dir" : "file") as "dir" | "file", size };
      })
      .sort((a, b) => (a.kind === b.kind ? a.name.localeCompare(b.name) : a.kind === "dir" ? -1 : 1));
    return { ok: true, path, entries };
  } catch (err) {
    const code = (err as NodeJS.ErrnoException).code;
    if (code === "ENOENT") return { ok: false, reason: "not-found" };
    if (code === "EACCES" || code === "EPERM") return { ok: false, reason: "permission-denied" };
    return { ok: false, reason: code ?? "unreadable" };
  }
}

export type UploadResult =
  | { ok: true; path: string; bytes: number }
  | { ok: false; reason: string };

export function writeUpload(sessionDir: string, relPath: string, base64Data: string): UploadResult {
  if (relPath.startsWith("/") || relPath.split("/").includes("..") || /[\x00-\x1f]/.test(relPath)) {
    return { ok: false, reason: "bad-relpath" };
  }
  let buf: Buffer;
  try {
    buf = Buffer.from(base64Data, "base64");
  } catch {
    return { ok: false, reason: "bad-base64" };
  }
  if (buf.length > MAX_UPLOAD_BYTES) return { ok: false, reason: "too-large" };
  const target = join(sessionDir, "uploads", relPath);
  mkdirSync(join(target, ".."), { recursive: true, mode: 0o700 });
  writeFileSync(target, buf, { mode: 0o600 });
  return { ok: true, path: target, bytes: buf.length };
}
