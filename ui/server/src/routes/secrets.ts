import { Hono } from "hono";
import type { SecretVault } from "../secrets/vault.js";
import type { JobService } from "../jobs/runner.js";

export function secretsRoutes(svc: JobService, vault: SecretVault): Hono {
  const app = new Hono();
  app.get("/api/jobs/:id/secrets", (c) => {
    const id = c.req.param("id");
    const job = svc.get(id);
    if (job === null) return c.json({ error: { code: "not-found", message: "unknown job" } }, 404);
    const names = vault.listNames(id);
    if (names.length === 0) {
      return c.json(
        { error: { code: "secret-gone", message: "no secret stored for this job (none produced, or server restarted)" } },
        410
      );
    }
    c.header("Cache-Control", "no-store");
    return c.json({ secrets: names.map((name) => ({ name, value: vault.get(id, name) ?? "" })) });
  });
  return app;
}
