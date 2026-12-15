// `recover passphrase-crack (--mnemonic "<phrase>" | --mnemonic-file <path> |
//   --mnemonic-stdin) --address <addr> --coin <btc|eth|cosmos>
//   --profile <profile.json> [--addresses <n>] [--no-gpu]`
//
// OFFLINE ONLY. The mnemonic is CORRECT but carries a forgotten BIP-39
// passphrase (25th word). The passphrase is a password: candidate guesses
// come from the existing profile + candidate generator, and each guess is
// verified by PBKDF2 seed derivation + address derivation against the known
// address until one matches.
//
// The mnemonic reaches the command three ways (see ../secret-input.ts): the
// legacy --mnemonic flag (argv leaks via ps aux + shell history), a file, or
// stdin. Exactly one source is required.
//
// SECURITY (guide §8.4): the input mnemonic AND the recovered passphrase are
// secrets — terminal only via `logger.reportSecret`, never to a log file. The
// returned {@link PassphraseCrackOutcome} carries the recovered value in the
// additive optional `passphrase` field (UI vault plumbing, M3 — the CLI
// ignores it); the CLI-facing signal stays the boolean `passphraseRecovered`.
// Progress lines carry counts only.

import { Command } from "commander";
import { green, red, gray } from "../colors.js";
import { mnemonicToSeedSync } from "bip39";

import { crackPassphrase, DEFAULT_ADDRESS_COUNT } from "../../seed-recover/passphrase-engine.js";
import { deriveAddresses, matchesAddress, validateCoin } from "../../seed-recover/derive.js";
import { buildContextFromCommand } from "../context.js";
import { resolveSecretInput } from "../secret-input.js";

import type { CliContext } from "../context.js";

export interface PassphraseCrackInput {
  /** The correct BIP-39 mnemonic (secret). */
  mnemonic: string;
  /** Known address derived from mnemonic + passphrase (the oracle). */
  address: string;
  /** btc | eth | cosmos. */
  coin: string;
  /** Path to the password profile JSON (candidate source). */
  profile: string;
  /** Address indices derived per path; 1 by default (see engine comment). */
  addresses?: number;
  /** GPU (hashcat) fast-path; undefined/true = enabled, false = CPU-only. */
  gpu?: boolean;
  /**
   * Progress seam (additive — the CLI passes none): called with the engine's
   * per-batch {tested, elapsedMs} snapshot IN ADDITION to the throttled logger
   * line below (both, never either/or). Counts only — never secrets.
   */
  onProgress?: (p: { tested: number; elapsedMs: number }) => void;
  ctx: CliContext;
}

export interface PassphraseCrackOutcome {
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
  /** Total candidate passphrases derived + compared. */
  candidatesTested: number;
  elapsedMs: number;
  /** Candidates per second. */
  throughput: number;
  reportLines: string[];
  error?: string;
}

/**
 * Run the passphrase-crack command: validate the mnemonic, run the cracking
 * engine, and print status + the recovered passphrase to the terminal ONLY.
 */
export async function runPassphraseCrack(
  input: PassphraseCrackInput
): Promise<PassphraseCrackOutcome> {
  const { ctx } = input;
  const { logger } = ctx;
  const lines: string[] = [];

  const emit = (line: string): void => {
    lines.push(line);
    logger.report(line);
  };

  const fail = (message: string): PassphraseCrackOutcome => {
    logger.error(message);
    emit(red(message));
    return {
      ok: false,
      found: false,
      passphraseRecovered: false,
      candidatesTested: 0,
      elapsedMs: 0,
      throughput: 0,
      reportLines: lines,
      error: message,
    };
  };

  // 1. Parse inputs (fail fast, before any candidate work).
  let coin: ReturnType<typeof validateCoin>;
  let addresses: number | undefined;
  try {
    coin = validateCoin(input.coin);
    if (input.addresses !== undefined) {
      addresses = input.addresses;
    }
  } catch (err) {
    // Engine/derive errors already carry their own module prefix.
    return fail((err as Error).message);
  }

  emit(
    green(
      `passphrase-crack: cracking the BIP-39 passphrase for ${coin} address ${input.address} ` +
        `(profile: ${input.profile}; ${addresses ?? DEFAULT_ADDRESS_COUNT} address index/paths per candidate)`
    )
  );

  // 2. Run the engine. Progress lines are NON-sensitive (counts + timing only).
  let lastProgressLog = 0;
  let result;
  try {
    result = await crackPassphrase({
      mnemonic: input.mnemonic,
      knownAddress: input.address,
      coin,
      profileFile: input.profile,
      addressCount: addresses,
      // TODO(future): GPU fast-path (hashcat BIP-39 modes) — CPU-only today,
      // so --no-gpu is an honest no-op for now.
      gpu: input.gpu !== false,
      onProgress: (p) => {
        // BOTH-call semantics: the additive input seam fires on EVERY batch;
        // the throttled logger line below is unchanged (CLI passes no seam).
        input.onProgress?.(p);
        const now = Date.now();
        if (now - lastProgressLog >= 1000) {
          lastProgressLog = now;
          logger.info(
            `passphrase-crack: tested ${p.tested} candidates, elapsed ${(p.elapsedMs / 1000).toFixed(1)}s`
          );
        }
      },
    });
  } catch (err) {
    return fail((err as Error).message);
  }

  // 3. Summary logging (safe for a log file — no secrets).
  logger.info(
    `passphrase-crack: tested ${result.candidatesTested} candidates in ${result.elapsedMs}ms ` +
      `(${result.throughput.toFixed(1)}/s) found=${result.found}`
  );

  if (!result.found || result.passphrase === null) {
    emit(
      red(
        `not found — no candidate passphrase derived ${coin} address ${input.address} ` +
          `(tried the profile's candidates; raise --addresses or enrich the profile if the address is beyond index 0)`
      )
    );
    return {
      ok: true,
      found: false,
      passphraseRecovered: false,
      candidatesTested: result.candidatesTested,
      elapsedMs: result.elapsedMs,
      throughput: result.throughput,
      reportLines: lines,
    };
  }

  // 4. FOUND — print the verification line, then the secret (terminal only).
  emit(green(`✓ FOUND the passphrase (verified against ${input.address})`));
  logger.reportSecret(`  passphrase (terminal only): ${result.passphrase}`);

  // Derived addresses are NOT secrets: show the matched index of every path.
  try {
    const seed = mnemonicToSeedSync(input.mnemonic, result.passphrase);
    for (const derived of deriveAddresses(seed, coin, addresses ?? DEFAULT_ADDRESS_COUNT)) {
      if (matchesAddress(derived.address, input.address, coin)) {
        emit(gray(`  matched ${coin} (${derived.format} ${derived.path}): ${derived.address}`));
      }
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
    elapsedMs: result.elapsedMs,
    throughput: result.throughput,
    reportLines: lines,
  };
}

/**
 * Register `recover passphrase-crack (--mnemonic ... | --mnemonic-file <path> |
 * --mnemonic-stdin) --address ... --coin ... --profile <profile.json>
 * [--addresses <n>] [--no-gpu]`.
 */
export function registerPassphraseCrack(program: Command): void {
  program
    .command("passphrase-crack")
    .description(
      "Recover a forgotten BIP-39 passphrase (25th word) from candidates in a profile, verified against a known address"
    )
    .option(
      "--mnemonic <phrase>",
      'the correct BIP-39 mnemonic (secret; never printed), e.g. "fortune balcony kiss bottom dream obey repair legal actress hurdle offer dry". NOTE: argv is visible in ps aux and lands in shell history — prefer --mnemonic-file or --mnemonic-stdin'
    )
    .option(
      "--mnemonic-file <path>",
      "read the mnemonic from a file instead of argv (recommended; chmod 600 so only your user can read it; trailing whitespace is trimmed)"
    )
    .option(
      "--mnemonic-stdin",
      "read the mnemonic from stdin instead of argv (e.g. printf '%s' \"...\" | recover passphrase-crack --mnemonic-stdin; trailing whitespace is trimmed)"
    )
    .requiredOption("--address <addr>", "known address derived from mnemonic + passphrase (the oracle)")
    .requiredOption("--coin <coin>", "chain to derive: btc | eth | cosmos")
    .requiredOption("--profile <profile.json>", "password profile JSON feeding the candidate generator")
    .option(
      "--addresses <n>",
      `address indices derived per path per candidate (default ${DEFAULT_ADDRESS_COUNT}; raise to match an address beyond index 0)`
    )
    .option(
      "--no-gpu",
      "GPU acceleration — passphrase cracking is CPU-only today, so this flag is an accepted no-op"
    )
    .action((opts: Record<string, unknown>, command: Command) => {
      const ctx = buildContextFromCommand(command);
      const secret = resolveSecretInput({
        command: "passphrase-crack",
        name: "mnemonic",
        direct: typeof opts.mnemonic === "string" ? opts.mnemonic : undefined,
        file: typeof opts.mnemonicFile === "string" ? opts.mnemonicFile : undefined,
        stdin: opts.mnemonicStdin === true,
      });
      if (!secret.ok) {
        ctx.logger.error(secret.error);
        process.exitCode = 1;
        return;
      }
      return runPassphraseCrack({
        mnemonic: secret.value,
        address: String(opts.address),
        coin: String(opts.coin),
        profile: String(opts.profile),
        addresses: opts.addresses !== undefined ? Number(opts.addresses) : undefined,
        gpu: opts.gpu !== false,
        ctx,
      })
        .then(() => undefined)
        .catch((err: Error) => {
          ctx.logger.error(`passphrase-crack: ${err.message}`);
          process.exitCode = 1;
        });
    });
}
