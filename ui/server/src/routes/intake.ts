import { Hono } from "hono";
import { readdirSync, statSync } from "node:fs";
import { join } from "node:path";
import { z } from "zod";
import type { UiConfig } from "../types.js";
import { questionsPayload, buildProfileFile } from "../adapters/intake.js";

const intakeSchema = z.object({
  answers: z.record(z.unknown()),
  name: z.string().regex(/^[A-Za-z0-9_-]{1,64}$/).optional(),
});

export function intakeRoutes(cfg: UiConfig): Hono {
  const app = new Hono();
  app.get("/api/intake/questions", (c) => c.json(questionsPayload()));
  app.post("/api/intake", async (c) => {
    const body = await c.req.json().catch(() => null);
    const parsed = intakeSchema.safeParse(body);
    if (!parsed.success) return c.json({ error: { code: "bad-request", message: "invalid params" } }, 400);
    try {
      const res = await buildProfileFile(cfg, {
        answers: parsed.data.answers,
        name: parsed.data.name ?? "profile",
      });
      if (!res.ok) return c.json({ error: { code: "intake-failed", message: res.error ?? "intake failed" } }, 500);
      return c.json({ ok: res.ok, output: res.output, profile: res.profile, reportLines: res.reportLines });
    } catch (err) {
      return c.json({ error: { code: "internal", message: err instanceof Error ? err.message : String(err) } }, 500);
    }
  });
  app.get("/api/profiles", (c) => {
    const dir = join(cfg.sessionDir, "ui", "profiles");
    let names: string[] = [];
    try { names = readdirSync(dir).filter((f) => f.endsWith(".json")); } catch { names = []; }
    const profiles = names
      .map((name) => {
        const path = join(dir, name);
        const st = statSync(path);
        return { name, path, modifiedMs: st.mtimeMs, sizeBytes: st.size };
      })
      .sort((a, b) => b.modifiedMs - a.modifiedMs);
    return c.json({ profiles });
  });
  return app;
}
