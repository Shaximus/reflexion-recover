/// <reference path="../../../../src/cli/inquirer-shim.d.ts" />
import type { Writable } from "node:stream";
import { runIdentify, type IdentifyResult } from "../../../../src/cli/commands/identify.js";
import { createQuietContext } from "../cli-context.js";
import type { UiConfig } from "../types.js";

/**
 * Run the identify command against an already-resolved, absolute file path.
 * Sync surface: the result is returned inline and never persisted; the CLI's
 * terminal output is captured quietly and discarded.
 */
export async function identifyFile(cfg: UiConfig, file: string): Promise<IdentifyResult> {
  const { ctx } = createQuietContext(cfg.sessionDir);
  try {
    return await runIdentify({ file, ctx });
  } finally {
    (ctx.out as unknown as Writable).destroy();
  }
}
