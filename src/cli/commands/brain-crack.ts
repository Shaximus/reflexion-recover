// `recover brain-crack --address <addr> --coin <btc|eth>
//   --profile <profile.json> [--no-gpu]`
//
// OFFLINE ONLY. A brain wallet key is SHA256(passphrase) used DIRECTLY as a
// secp256k1 private key — no KDF. Candidate passphrases come from the
// existing profile + candidate generator; each guess is verified by
// SHA256 → address derivation (BTC: P2PKH uncompressed AND compressed, plus
// P2WPKH / P2SH-P2WPKH; ETH: ethers SigningKey) against the known address
// until one matches.
//
// SECURITY (guide §8.4): the recovered passphrase is a secret — terminal
// only via `logger.reportSecret`, never to a log file. The returned
// {@link BrainCrackOutcome} carries the recovered value in the additive
// optional `passphrase` field (UI vault plumbing, M3 — the CLI ignores it);
// the CLI-facing signal stays the boolean `passphraseRecovered`. Progress
// lines carry counts only.

import { Command } from "commander";
import { green, red, gray } from "../colors.js";

import {
  crackBrainWallet,
  brainWalletKey,
  deriveBrainWalletAddresses,
  matchesAddress,
  validateBrainWalletCoin,
} from "../../brain-wallet/engine.js";
import { buildContextFromCommand } from "../context.js";

import type { CliContext } from "../context.js";

export interface BrainCrackInput {
  /** Known address the passphrase must reproduce (the oracle). */
  address: string;
  /** btc | eth. */
  coin: string;
  /** Path to the password profile JSON (candidate source). */
  profile: string;
  /** GPU (hashcat custom pipeline) fast-path; undefined/true = enabled, false = CPU-only. */
  gpu?: boolean;
  /**
   * Progress seam (additive — the CLI passes none): called with the engine's
   * per-batch {tested, elapsedMs} snapshot IN ADDITION to the throttled logger
   * line below (both, never either/or). Counts only — never secrets.
   */
  onProgress?: (p: { tested: number; elapsedMs: number }) => void;
  ctx: CliContext;
}

export interface BrainCrackOutcome {
  ok: boolean;
  found: boolean;
  /** Whether the passphrase was recovered (boolean signal — the CLI uses this). */
  passphraseRecovered: boolean;
  /**
   * The recovered passphrase — ONLY on found:true. Additive UI plumbing
   * (M3): lets the operator UI vault expose the secret; the CLI ignores it.
   * Same secret-handling rules as above.
   */
  passphrase?: string;
  /** Total candidate passphrases hashed + derived + compared. */
  candidatesTested: number;
  /** Keys outside [1, n-1] skipped (expected ~0, p ~ 2^-128). */
  invalidKeysSkipped: number;
  elapsedMs: number;
  /** Candidates per second. */
  throughput: number;
  reportLines: string[];
  error?: string;
}

/**
 * Run the brain-crack command: validate inputs, run the cracking engine, and
 * print status + the recovered passphrase to the terminal ONLY.
 */
export async function runBrainCrack(input: BrainCrackInput): Promise<BrainCrackOutcome> {
  const { ctx } = input;
  const { logger } = ctx;
  const lines: string[] = [];

  const emit = (line: string): void => {
    lines.push(line);
    logger.report(line);
  };

  const fail = (message: string): BrainCrackOutcome => {
    logger.error(message);
    emit(red(message));
    return {
      ok: false,
      found: false,
      passphraseRecovered: false,
      candidatesTested: 0,
      invalidKeysSkipped: 0,
      elapsedMs: 0,
      throughput: 0,
      reportLines: lines,
      error: message,
    };
  };

  // 1. Parse inputs (fail fast, before any candidate work).
  let coin: ReturnType<typeof validateBrainWalletCoin>;
  try {
    coin = validateBrainWalletCoin(input.coin);
  } catch (err) {
    // Engine errors already carry their own module prefix.
    return fail((err as Error).message);
  }

  emit(
    green(
      `brain-crack: cracking the SHA256(passphrase) brain wallet for ${coin} address ${input.address} ` +
        `(profile: ${input.profile})`
    )
  );

  // 2. Run the engine. Progress lines are NON-sensitive (counts + timing only).
  let lastProgressLog = 0;
  let result;
  try {
    result = await crackBrainWallet({
      knownAddress: input.address,
      coin,
      profileFile: input.profile,
      // TODO(future): GPU acceleration via a custom hashcat pipeline —
      // CPU-only today, so --no-gpu is an honest no-op for now.
      gpu: input.gpu !== false,
      onProgress: (p) => {
        // BOTH-call semantics: the additive input seam fires on EVERY batch;
        // the throttled logger line below is unchanged (CLI passes no seam).
        input.onProgress?.(p);
        const now = Date.now();
        if (now - lastProgressLog >= 1000) {
          lastProgressLog = now;
          logger.info(
            `brain-crack: tested ${p.tested} candidates, elapsed ${(p.elapsedMs / 1000).toFixed(1)}s`
          );
        }
      },
    });
  } catch (err) {
    return fail((err as Error).message);
  }

  // 3. Summary logging (safe for a log file — no secrets).
  logger.info(
    `brain-crack: tested ${result.candidatesTested} candidates in ${result.elapsedMs}ms ` +
      `(${result.throughput.toFixed(1)}/s) found=${result.found} ` +
      `invalidKeysSkipped=${result.invalidKeysSkipped}`
  );

  if (!result.found || result.passphrase === null) {
    emit(
      red(
        `not found — no candidate passphrase derived ${coin} address ${input.address} ` +
          `(tried the profile's candidates; enrich the profile if the passphrase is outside its token space)`
      )
    );
    return {
      ok: true,
      found: false,
      passphraseRecovered: false,
      candidatesTested: result.candidatesTested,
      invalidKeysSkipped: result.invalidKeysSkipped,
      elapsedMs: result.elapsedMs,
      throughput: result.throughput,
      reportLines: lines,
    };
  }

  // 4. FOUND — print the verification line, then the secret (terminal only).
  emit(green(`✓ FOUND the passphrase (verified against ${input.address})`));
  logger.reportSecret(`  passphrase (terminal only): ${result.passphrase}`);

  // Derived addresses are NOT secrets: show every format the key reproduces
  // and which one matched the oracle.
  try {
    const key = brainWalletKey(result.passphrase);
    for (const derived of deriveBrainWalletAddresses(key, coin)) {
      const line = `  ${derived.format}: ${derived.address}`;
      emit(gray(matchesAddress(derived.address, input.address, coin) ? line : `${line} (no match)`));
    }
  } catch {
    // Display-only: a derivation hiccup must not undo the recovery.
  }

  return {
    ok: true,
    found: true,
    passphraseRecovered: true,
    passphrase: result.passphrase,
    candidatesTested: result.candidatesTested,
    invalidKeysSkipped: result.invalidKeysSkipped,
    elapsedMs: result.elapsedMs,
    throughput: result.throughput,
    reportLines: lines,
  };
}

/**
 * Register `recover brain-crack --address ... --coin <btc|eth>
 * --profile <profile.json> [--no-gpu]`.
 */
export function registerBrainCrack(program: Command): void {
  program
    .command("brain-crack")
    .description(
      "Recover a brain-wallet passphrase (key = SHA256(passphrase), no KDF) from candidates in a profile, verified against a known address"
    )
    .requiredOption("--address <addr>", "known address derived from SHA256(passphrase) (the oracle)")
    .requiredOption("--coin <coin>", "chain to derive: btc | eth")
    .requiredOption("--profile <profile.json>", "password profile JSON feeding the candidate generator")
    .option(
      "--no-gpu",
      "GPU acceleration — brain cracking is CPU-only today, so this flag is an accepted no-op"
    )
    .action((opts: Record<string, unknown>, command: Command) => {
      const ctx = buildContextFromCommand(command);
      return runBrainCrack({
        address: String(opts.address),
        coin: String(opts.coin),
        profile: String(opts.profile),
        gpu: opts.gpu !== false,
        ctx,
      })
        .then(() => undefined)
        .catch((err: Error) => {
          ctx.logger.error(`brain-crack: ${err.message}`);
          process.exitCode = 1;
        });
    });
}
