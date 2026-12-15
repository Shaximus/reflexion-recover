/// <reference path="../../../../src/cli/inquirer-shim.d.ts" />
import type { Writable } from "node:stream";
import { runDecrypt, type DecryptResult } from "../../../../src/cli/commands/decrypt.js";
import { createQuietContext } from "../cli-context.js";
import type { UiConfig } from "../types.js";

export interface DecryptSyncOutcome {
  /** The DecryptResult MINUS the additive mnemonic field (safe to return inline). */
  result: Omit<DecryptResult, "mnemonic">;
  /** `[{ name: "mnemonic", value }]` when a mnemonic was recovered, else `[]`. */
  secrets: { name: "mnemonic"; value: string }[];
}

/**
 * Run the decrypt command against an already-resolved, absolute wallet path.
 * Sync results are never persisted, so the recovered mnemonic is safe to hand
 * back inline (split off `result` into `secrets`); the vault remains job-only.
 */
export async function decryptFile(
  cfg: UiConfig,
  input: { walletFile: string; password: string; expectedAddress?: string }
): Promise<DecryptSyncOutcome> {
  const { ctx } = createQuietContext(cfg.sessionDir);
  try {
    const result = await runDecrypt({ ...input, ctx });
    const { mnemonic, ...rest } = result;
    return {
      result: rest,
      secrets: mnemonic ? [{ name: "mnemonic", value: mnemonic }] : [],
    };
  } finally {
    (ctx.out as unknown as Writable).destroy();
  }
}
