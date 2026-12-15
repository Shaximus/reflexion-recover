/// <reference path="../../../../src/cli/inquirer-shim.d.ts" />
import { z } from "zod";
import type { Writable } from "node:stream";
import { runKeyForensics } from "../../../../src/cli/commands/key-forensics.js";
import { createQuietContext } from "../cli-context.js";
import { resolveWithinRoots } from "../fs/paths.js";
import type { JobContext, JobOutcome, JobRunner } from "../types.js";

// Wire param surface mirrors the CLI flags (registerKeyForensics), with two
// deliberate deltas: the damaged-key flag --key travels as `privkey` (the
// registry masks param VALUES by key name and SECRET_KEY does not match a bare
// "key"; this adapter maps privkey -> KeyForensicsInput.key), and
// --mnemonic-stdin is dropped (no stdin over HTTP — mnemonic/mnemonicFile/
// seedHex cover the input paths). The brief's "language" param has no CLI
// counterpart (BIP-85 app 39' is English-only; --words is a word COUNT) and is
// likewise not on the wire.
const paramsSchema = z.object({
  mode: z.enum(["wif-repair", "xprv-repair", "nonce-reuse", "bip85"]),
  /** Damaged WIF/hex/xprv (repair modes) — SECRET_KEY-matched name; maps to KeyForensicsInput.key. */
  privkey: z.string().min(1).optional(),
  /** Exported signatures file (nonce-reuse) — resolved within allowed roots. */
  signatures: z.string().min(1).optional(),
  /** Optional 66/130-hex pubkey for nonce-reuse verification. */
  pubkey: z.string().min(1).optional(),
  /** Mask-count cap (repair modes) — clamped to 1..4 server-side. */
  maxUnknown: z.number().int().optional(),
  /** Enumerate every valid repair instead of the first (repair modes). */
  all: z.boolean().optional(),
  /** bip85 parent BIP-39 mnemonic (SECRET_KEY-matched name → registry-masked). */
  mnemonic: z.string().min(1).optional(),
  /** bip85 parent mnemonic file (resolved within allowed roots). */
  mnemonicFile: z.string().min(1).optional(),
  /** bip85 raw BIP-32 seed hex (alternative to the mnemonic family) — SECRET_KEY-matched name → registry-masked. */
  seedHex: z.string().min(1).optional(),
  /** bip85 comma-separated app numbers. */
  apps: z.string().min(1).optional(),
  /** bip85 app 39' BIP-39 word count. */
  words: z.number().int().optional(),
  /** bip85 app 128169' entropy byte count. */
  hexBytes: z.number().int().optional(),
  /** bip85 index spec ("0-4" or "0,2,3"). */
  indices: z.string().min(1).optional(),
});

/**
 * Key-forensics job adapter. runKeyForensics is ASYNC: the repair modes
 * (wif-repair, xprv-repair) yield the event loop between cancel checks, so SSE
 * progress and REST requests keep flowing mid-run and the job is cancellable —
 * ctx.shouldCancel is passed through, and a cancelled repair maps to the
 * "cancelled" terminal status. Bounded by the server-side maxUnknown clamp
 * (1..4, hard cap 4 per the plan's UI-guard guidance; the UI form default is
 * Task 5's concern). nonce-reuse/bip85 finish in milliseconds — the
 * shouldCancel flag is simply never consulted by them (same wrapper).
 *
 * Secret extraction: runKeyForensics carries recovered values in the ADDITIVE
 * KeyForensicsResult.secrets field (set where the command calls reportSecret —
 * values in hand, no sink parsing). The job's vault secret is the FIRST entry
 * (primary artifact per recovery); the summary carries counts/messages only.
 * Engine-level failures and no-recovery outcomes share the ok:false channel,
 * so !ok maps to not-found with the engine's message as the note.
 */
export const keyForensicsRunner: JobRunner = {
  capability: "key-forensics",
  async run(ctx: JobContext): Promise<JobOutcome> {
    const parsed = paramsSchema.safeParse(ctx.params);
    if (!parsed.success) {
      return { status: "failed", summary: { found: false }, error: `invalid params: ${parsed.error.message}` };
    }
    const p = parsed.data;

    // Mode-required params: the CLI checks these inside runKeyForensics; the
    // adapter fails fast so a mode's flags are never silently ignored.
    if ((p.mode === "wif-repair" || p.mode === "xprv-repair") && p.privkey === undefined) {
      return { status: "failed", summary: { found: false }, error: `invalid params: mode "${p.mode}" requires "privkey"` };
    }
    if (p.mode === "nonce-reuse" && p.signatures === undefined) {
      return { status: "failed", summary: { found: false }, error: 'invalid params: mode "nonce-reuse" requires "signatures"' };
    }
    if (p.mode === "bip85" && p.mnemonic === undefined && p.mnemonicFile === undefined && p.seedHex === undefined) {
      return {
        status: "failed",
        summary: { found: false },
        error: 'invalid params: mode "bip85" requires "mnemonic", "mnemonicFile" or "seedHex"',
      };
    }

    // Allowed-roots resolution for user-supplied PATHS (signatures file,
    // mnemonic file) BEFORE any filesystem access — key material is inline,
    // never a path. Empty allowedRoots = no restriction (JobService default).
    let signatures = p.signatures;
    let mnemonicFile = p.mnemonicFile;
    if (ctx.allowedRoots.length > 0) {
      if (signatures !== undefined) {
        const sr = resolveWithinRoots(ctx.allowedRoots, signatures);
        if (!sr.ok) {
          return {
            status: "failed",
            summary: { found: false },
            error: `key-forensics: path not under allowed roots (${sr.reason}): "${signatures}"`,
          };
        }
        signatures = sr.path;
      }
      if (mnemonicFile !== undefined) {
        const mr = resolveWithinRoots(ctx.allowedRoots, mnemonicFile);
        if (!mr.ok) {
          return {
            status: "failed",
            summary: { found: false },
            error: `key-forensics: path not under allowed roots (${mr.reason}): "${mnemonicFile}"`,
          };
        }
        mnemonicFile = mr.path;
      }
    }

    const { ctx: quiet } = createQuietContext(ctx.sessionDir);
    try {
      const result = await runKeyForensics({
        mode: p.mode,
        // Wire param privkey -> command field key.
        key: p.privkey,
        signatures,
        pubkey: p.pubkey,
        // Server-side clamp: hard cap 4; omitted => engine default (CLI parity).
        maxUnknown: p.maxUnknown !== undefined ? Math.min(4, Math.max(1, p.maxUnknown)) : undefined,
        all: p.all,
        mnemonic: p.mnemonic,
        mnemonicFile,
        seedHex: p.seedHex,
        apps: p.apps,
        words: p.words,
        hexBytes: p.hexBytes,
        indices: p.indices,
        // Live counter seam (M4): repair modes only — examined count.
        onProgress: (n) => ctx.emitProgress({ examined: n }),
        // Cancel seam (throughput-debt T4): repair modes consult it every
        // CANCEL_CHECK_EVERY candidates; a cancelled repair returns cancelled:true.
        shouldCancel: ctx.shouldCancel,
        ctx: quiet,
      });
      if (result.cancelled === true) {
        return { status: "cancelled", summary: { found: false, note: "cancelled" } };
      }
      const secret = result.ok ? result.secrets?.[0] : undefined;
      if (result.ok && secret !== undefined) {
        return {
          status: "found",
          summary: { found: true },
          // The vault is the only disk-adjacent surface that holds the secret.
          secret: { name: secret.name, value: secret.value },
        };
      }
      return { status: "not-found", summary: { found: false, note: result.message } };
    } catch (err) {
      return { status: "failed", summary: { found: false }, error: err instanceof Error ? err.message : String(err) };
    } finally {
      (quiet.out as unknown as Writable).destroy();
    }
  },
};
