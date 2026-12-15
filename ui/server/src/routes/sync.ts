import { Hono } from "hono";
import { z } from "zod";
import { resolveWithinRoots } from "../fs/paths.js";
import { identifyFile } from "../adapters/identify.js";
import { decryptFile } from "../adapters/decrypt.js";
import type { SecretVault } from "../secrets/vault.js";
import type { UiConfig } from "../types.js";

const identifySchema = z.object({ file: z.string().min(1) });
const decryptSchema = z.object({
  walletFile: z.string().min(1),
  password: z.string(),
  expectedAddress: z.string().min(1).optional(),
});

/**
 * Sync identify + decrypt routes. Sync results are never persisted (no job
 * record, no registry entry), so the decrypt response may carry the recovered
 * mnemonic inline in `secrets` (Cache-Control: no-store); the vault stays
 * job-only. `opts.vault` is accepted for future use and unused today.
 */
export function syncRoutes(cfg: UiConfig, _opts: { vault?: SecretVault } = {}): Hono {
  const app = new Hono();
  app.post("/api/sync/identify", async (c) => {
    const parsed = identifySchema.safeParse(await c.req.json().catch(() => null));
    if (!parsed.success) return c.json({ error: { code: "bad-request", message: "invalid params" } }, 400);
    const resolved = resolveWithinRoots(cfg.allowedRoots, parsed.data.file);
    if (!resolved.ok) return c.json({ error: { code: resolved.reason, message: "path not under allowed roots" } }, 400);
    try {
      const result = await identifyFile(cfg, resolved.path);
      return c.json({ result });
    } catch (err) {
      return c.json({ error: { code: "internal", message: err instanceof Error ? err.message : String(err) } }, 500);
    }
  });
  app.post("/api/sync/decrypt", async (c) => {
    const parsed = decryptSchema.safeParse(await c.req.json().catch(() => null));
    if (!parsed.success) return c.json({ error: { code: "bad-request", message: "invalid params" } }, 400);
    const resolved = resolveWithinRoots(cfg.allowedRoots, parsed.data.walletFile);
    if (!resolved.ok) return c.json({ error: { code: resolved.reason, message: "path not under allowed roots" } }, 400);
    try {
      const { result, secrets } = await decryptFile(cfg, {
        walletFile: resolved.path,
        password: parsed.data.password,
        expectedAddress: parsed.data.expectedAddress,
      });
      c.header("Cache-Control", "no-store");
      return c.json({ result, secrets });
    } catch (err) {
      return c.json({ error: { code: "internal", message: err instanceof Error ? err.message : String(err) } }, 500);
    }
  });
  return app;
}
