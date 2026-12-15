import { Hono } from "hono";
import { z } from "zod";
import { resolveWithinRoots } from "../fs/paths.js";
import { identifyFile } from "../adapters/identify.js";
import { decryptFile } from "../adapters/decrypt.js";
import { runReportSync } from "../adapters/report.js";
import { previewWipe } from "../adapters/wipe.js";
import { runSolanaSync } from "../adapters/solana.js";
import { runPathScanSync } from "../adapters/path-scan.js";
import type { SecretVault } from "../secrets/vault.js";
import { DEFAULT_SYNC_TIMEOUT_MS, TimeoutError, withTimeout } from "../timeout.js";
import type { UiConfig } from "../types.js";

const identifySchema = z.object({ file: z.string().min(1) });
const decryptSchema = z.object({
  walletFile: z.string().min(1),
  password: z.string(),
  expectedAddress: z.string().min(1).optional(),
});
const reportSchema = z.object({
  sessionDir: z.string().min(1).optional(),
  format: z.enum(["md", "pdf"]).optional(),
  protectionPassword: z.string().optional(),
  walletType: z.string().optional(),
  verifiedAddress: z.string().optional(),
  status: z.enum(["recovered", "not_recovered", "in_progress"]).optional(),
});
const wipePreviewSchema = z.object({ sessionDir: z.string().min(1).optional() });
const solanaSchema = z.object({
  keypair: z.string().min(1),
  out: z.string().min(1).optional(),
});
// depth is deliberately NOT z.number().int() — the handler silently clamps it
// into the CLI's sane 1..20 range (see the route body) instead of 400ing.
const pathScanSchema = z.object({
  mnemonic: z.string().min(1),
  passphrase: z.string().optional(),
  coin: z.enum(["btc", "eth", "cosmos", "sol", "all"]).optional(),
  depth: z.number().optional(),
});

/**
 * Sync identify + decrypt + report + wipe-preview + solana + path-scan routes.
 * Sync results are never persisted (no job record, no registry entry), so the decrypt response
 * may carry the recovered mnemonic inline in `secrets` (Cache-Control:
 * no-store); the vault stays job-only. The report response is the ReportResult
 * verbatim — the markdown is the client deliverable, not a secret, and the UI
 * never persists it. `opts.vault` is accepted for future use and unused today.
 *
 * SYNC TIMEOUTS: every handler races its command against cfg.syncTimeoutMs
 * (env SYNC_TIMEOUT_MS, default 30000ms) via withTimeout. On expiry the
 * response is 504 {error:{code:"timeout",message:"command exceeded <n>ms"}}.
 * The underlying work is NOT cancelled (Promise.race semantics): it continues
 * to completion and its result is discarded; the abandoned promise's late
 * rejection is silenced (withTimeout attaches a noop catch), and each
 * adapter's quiet-ctx capture sink is destroyed by the adapter's own finally
 * block when the abandoned work finishes, releasing its buffer. Caveat: the
 * timer only fires when the event loop is free, so a fully synchronous
 * command (path-scan derivation) delivers its result late rather than a 504 —
 * see withTimeout's docs.
 */
export function syncRoutes(cfg: UiConfig, _opts: { vault?: SecretVault } = {}): Hono {
  const app = new Hono();
  const timeoutMs = cfg.syncTimeoutMs ?? DEFAULT_SYNC_TIMEOUT_MS;
  app.post("/api/sync/identify", async (c) => {
    const parsed = identifySchema.safeParse(await c.req.json().catch(() => null));
    if (!parsed.success) return c.json({ error: { code: "bad-request", message: "invalid params" } }, 400);
    const resolved = resolveWithinRoots(cfg.allowedRoots, parsed.data.file);
    if (!resolved.ok) return c.json({ error: { code: resolved.reason, message: "path not under allowed roots" } }, 400);
    try {
      const result = await withTimeout(identifyFile(cfg, resolved.path), timeoutMs);
      return c.json({ result });
    } catch (err) {
      if (err instanceof TimeoutError) return c.json({ error: { code: "timeout", message: err.message } }, 504);
      return c.json({ error: { code: "internal", message: err instanceof Error ? err.message : String(err) } }, 500);
    }
  });
  app.post("/api/sync/decrypt", async (c) => {
    const parsed = decryptSchema.safeParse(await c.req.json().catch(() => null));
    if (!parsed.success) return c.json({ error: { code: "bad-request", message: "invalid params" } }, 400);
    const resolved = resolveWithinRoots(cfg.allowedRoots, parsed.data.walletFile);
    if (!resolved.ok) return c.json({ error: { code: resolved.reason, message: "path not under allowed roots" } }, 400);
    try {
      const { result, secrets } = await withTimeout(
        decryptFile(cfg, {
          walletFile: resolved.path,
          password: parsed.data.password,
          expectedAddress: parsed.data.expectedAddress,
        }),
        timeoutMs
      );
      c.header("Cache-Control", "no-store");
      return c.json({ result, secrets });
    } catch (err) {
      if (err instanceof TimeoutError) return c.json({ error: { code: "timeout", message: err.message } }, 504);
      return c.json({ error: { code: "internal", message: err instanceof Error ? err.message : String(err) } }, 500);
    }
  });
  app.post("/api/sync/report", async (c) => {
    const parsed = reportSchema.safeParse(await c.req.json().catch(() => null));
    if (!parsed.success) return c.json({ error: { code: "bad-request", message: "invalid params" } }, 400);
    const resolved = resolveWithinRoots(cfg.allowedRoots, parsed.data.sessionDir ?? cfg.sessionDir);
    if (!resolved.ok) return c.json({ error: { code: resolved.reason, message: "path not under allowed roots" } }, 400);
    try {
      const result = await withTimeout(
        runReportSync(cfg, {
          sessionDir: resolved.path,
          format: parsed.data.format ?? "md",
          protectionPassword: parsed.data.protectionPassword,
          walletType: parsed.data.walletType,
          verifiedAddress: parsed.data.verifiedAddress,
          status: parsed.data.status,
        }),
        timeoutMs
      );
      return c.json(result);
    } catch (err) {
      if (err instanceof TimeoutError) return c.json({ error: { code: "timeout", message: err.message } }, 504);
      return c.json({ error: { code: "internal", message: err instanceof Error ? err.message : String(err) } }, 500);
    }
  });
  app.post("/api/sync/solana", async (c) => {
    const parsed = solanaSchema.safeParse(await c.req.json().catch(() => null));
    if (!parsed.success) return c.json({ error: { code: "bad-request", message: "invalid params" } }, 400);
    // `out` is a write path — roots-resolved here (400 on escape) BEFORE any
    // write; the keypair itself may be a path OR a literal secret, a
    // distinction the adapter resolves (see runSolanaSync's heuristic).
    let out = parsed.data.out;
    if (out !== undefined) {
      const resolvedOut = resolveWithinRoots(cfg.allowedRoots, out);
      if (!resolvedOut.ok) {
        return c.json({ error: { code: resolvedOut.reason, message: "path not under allowed roots" } }, 400);
      }
      out = resolvedOut.path;
    }
    try {
      const { result, secrets } = await withTimeout(
        runSolanaSync(cfg, { keypair: parsed.data.keypair, out }),
        timeoutMs
      );
      // The inline privateKey secret is never persisted (no-store, like decrypt).
      c.header("Cache-Control", "no-store");
      return c.json({ result, secrets });
    } catch (err) {
      if (err instanceof TimeoutError) return c.json({ error: { code: "timeout", message: err.message } }, 504);
      return c.json({ error: { code: "internal", message: err instanceof Error ? err.message : String(err) } }, 500);
    }
  });
  app.post("/api/sync/path-scan", async (c) => {
    const parsed = pathScanSchema.safeParse(await c.req.json().catch(() => null));
    if (!parsed.success) return c.json({ error: { code: "bad-request", message: "invalid params" } }, 400);
    // Silent depth clamp to the CLI's sane 1..20 range (fractional truncated);
    // the response echoes the EFFECTIVE depth so the client sees what ran.
    const depth = Math.min(20, Math.max(1, Math.trunc(parsed.data.depth ?? 5)));
    try {
      const result = await withTimeout(
        runPathScanSync(cfg, {
          mnemonic: parsed.data.mnemonic,
          passphrase: parsed.data.passphrase,
          coin: parsed.data.coin ?? "all",
          depth,
        }),
        timeoutMs
      );
      // The mnemonic/passphrase are request-body secrets; groups/addresses are
      // NOT secret, but no-store for uniformity with the other secret-adjacent
      // sync routes. Nothing is persisted (no registry entry).
      c.header("Cache-Control", "no-store");
      return c.json({ result, depth });
    } catch (err) {
      if (err instanceof TimeoutError) return c.json({ error: { code: "timeout", message: err.message } }, 504);
      return c.json({ error: { code: "internal", message: err instanceof Error ? err.message : String(err) } }, 500);
    }
  });
  app.post("/api/sync/wipe-preview", async (c) => {
    const parsed = wipePreviewSchema.safeParse(await c.req.json().catch(() => null));
    if (!parsed.success) return c.json({ error: { code: "bad-request", message: "invalid params" } }, 400);
    const resolved = resolveWithinRoots(cfg.allowedRoots, parsed.data.sessionDir ?? cfg.sessionDir);
    if (!resolved.ok) return c.json({ error: { code: resolved.reason, message: "path not under allowed roots" } }, 400);
    try {
      const result = await withTimeout(previewWipe(cfg, resolved.path), timeoutMs);
      return c.json({ result });
    } catch (err) {
      if (err instanceof TimeoutError) return c.json({ error: { code: "timeout", message: err.message } }, 504);
      return c.json({ error: { code: "internal", message: err instanceof Error ? err.message : String(err) } }, 500);
    }
  });
  return app;
}
