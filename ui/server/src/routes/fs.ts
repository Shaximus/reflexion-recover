import { Hono } from "hono";
import { z } from "zod";
import type { UiConfig } from "../types.js";
import { listDir, resolveWithinRoots, writeUpload } from "../fs/paths.js";

const uploadSchema = z.object({ relPath: z.string().min(1), base64: z.string() });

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
