import { Hono } from "hono";
import { z } from "zod";
import { closeSync, openSync, readSync, statSync } from "node:fs";
import type { UiConfig } from "../types.js";
import { listDir, resolveWithinRoots, writeUpload } from "../fs/paths.js";

const uploadSchema = z.object({ relPath: z.string().min(1), base64: z.string() });

/** Text-read cap for GET /api/fs/file — larger files come back truncated. */
const MAX_TEXT_BYTES = 1024 * 1024;

export function fsRoutes(cfg: UiConfig): Hono {
  const app = new Hono();

  app.get("/api/fs", (c) => {
    const raw = c.req.query("path");
    if (raw === undefined) return c.json({ error: { code: "bad-request", message: "missing ?path=" } }, 400);
    const resolved = resolveWithinRoots(cfg.allowedRoots, raw);
    if (!resolved.ok) return c.json({ error: { code: resolved.reason, message: `path not under allowed roots: ${raw}` } }, 400);
    const listed = listDir(resolved.path);
    if (!listed.ok) {
      const status = listed.reason === "not-found" ? 404 : 400;
      return c.json({ error: { code: listed.reason, message: listed.reason } }, status);
    }
    return c.json({ path: listed.path, entries: listed.entries });
  });

  // File read for the recovery-suite output browsers (artifacts/forensics):
  // TEXT-ONLY intent — the bytes are handed back as a UTF-8 string and the
  // client renders them as-is in a <pre>; no binary detection. Larger files
  // come back truncated (first MAX_TEXT_BYTES, truncated=true, sizeBytes =
  // the full size). The read is fd-based so a pointed-at GB-scale file never
  // lands whole in memory.
  app.get("/api/fs/file", (c) => {
    const raw = c.req.query("path");
    if (raw === undefined) return c.json({ error: { code: "bad-request", message: "missing ?path=" } }, 400);
    const resolved = resolveWithinRoots(cfg.allowedRoots, raw);
    if (!resolved.ok) return c.json({ error: { code: resolved.reason, message: `path not under allowed roots: ${raw}` } }, 400);
    let stat;
    try {
      stat = statSync(resolved.path);
    } catch (err) {
      const code = (err as NodeJS.ErrnoException).code;
      const status = code === "ENOENT" ? 404 : 400;
      const reason = code === "ENOENT" ? "not-found" : code === "EACCES" || code === "EPERM" ? "permission-denied" : "unreadable";
      return c.json({ error: { code: reason, message: reason } }, status);
    }
    if (stat.isDirectory()) return c.json({ error: { code: "not-a-file", message: `not a file: ${resolved.path}` } }, 400);
    const len = Math.min(stat.size, MAX_TEXT_BYTES);
    const buf = Buffer.alloc(len);
    const fd = openSync(resolved.path, "r");
    try {
      let off = 0;
      while (off < len) {
        const n = readSync(fd, buf, off, len - off, off);
        if (n <= 0) break;
        off += n;
      }
      // UTF-8 truncation boundary: if the read cap landed mid-character, back
      // the decode end off to the incomplete character's lead byte so no
      // U+FFFD appears at the boundary. A character that completes exactly at
      // the cap (or a non-truncated read) is kept whole.
      let decodeEnd = off;
      if (decodeEnd > 0 && decodeEnd < stat.size) {
        let start = decodeEnd - 1;
        for (let i = 0; i < 3 && start > 0 && ((buf[start] ?? 0) & 0xc0) === 0x80; i += 1) start -= 1;
        const lead = buf[start] ?? 0;
        const seqLen = lead >= 0xf0 ? 4 : lead >= 0xe0 ? 3 : lead >= 0xc0 ? 2 : 1;
        if (decodeEnd - start < seqLen) decodeEnd = start;
      }
      c.header("Cache-Control", "no-store");
      return c.json({ path: resolved.path, content: buf.subarray(0, decodeEnd).toString("utf8"), sizeBytes: stat.size, truncated: stat.size > MAX_TEXT_BYTES });
    } finally {
      closeSync(fd);
    }
  });

  app.post("/api/upload", async (c) => {
    const body = await c.req.json().catch(() => null);
    const parsed = uploadSchema.safeParse(body);
    if (!parsed.success) return c.json({ error: { code: "bad-request", message: parsed.error.message } }, 400);
    const res = writeUpload(cfg.sessionDir, parsed.data.relPath, parsed.data.base64);
    if (!res.ok) {
      const status = res.reason === "too-large" ? 413 : 400;
      return c.json({ error: { code: res.reason, message: res.reason } }, status);
    }
    return c.json({ path: res.path, bytes: res.bytes });
  });

  return app;
}
