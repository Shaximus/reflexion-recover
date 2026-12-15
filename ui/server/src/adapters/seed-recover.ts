import { z } from "zod";
import { recoverSeed } from "../../../../src/seed-recover/engine.js";
import type { JobContext, JobOutcome, JobRunner } from "../types.js";

const paramsSchema = z.object({
  phrase: z.union([z.string().min(1), z.array(z.string().min(1)).min(12).max(24)]),
  knownAddress: z.string().min(1),
  coin: z.enum(["btc", "eth", "cosmos"]),
  positions: z.array(z.number().int().positive()).optional(),
  passphrase: z.string().optional(),
  gpu: z.boolean().optional(),
});

export const seedRecoverRunner: JobRunner = {
  capability: "seed-recover",
  async run(ctx: JobContext): Promise<JobOutcome> {
    const parsed = paramsSchema.safeParse(ctx.params);
    if (!parsed.success) {
      return { status: "failed", summary: { found: false }, error: `invalid params: ${parsed.error.message}` };
    }
    const p = parsed.data;
    const phrase = typeof p.phrase === "string" ? p.phrase.trim().split(/\s+/) : p.phrase;
    const result = await recoverSeed({
      phrase,
      knownAddress: p.knownAddress,
      coin: p.coin,
      positions: p.positions,
      passphrase: p.passphrase ?? "",
      gpu: p.gpu ?? false,
      onProgress: (prog) => ctx.emitProgress(prog),
      shouldCancel: ctx.shouldCancel,
    });
    const base = { candidatesTested: result.candidatesTested, elapsedMs: result.elapsedMs };
    if (result.cancelled) return { status: "cancelled", summary: { found: false, ...base, note: "cancelled" } };
    if (result.found && result.mnemonic !== null) {
      return { status: "found", summary: { found: true, ...base }, secret: { name: "mnemonic", value: result.mnemonic } };
    }
    return { status: "not-found", summary: { found: false, ...base, note: "no address match within the search space" } };
  },
};
