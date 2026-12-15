// `recover seed-recover (--phrase "<partial mnemonic>" | --phrase-file <path> |
//   --phrase-stdin) --address <addr> --coin <btc|eth|cosmos>`
//   [--positions "3,7"] [--passphrase <bip39pass> | --passphrase-file <path> |
//   --passphrase-stdin] [--no-gpu]`
//
// OFFLINE ONLY. Recovers a BIP-39 mnemonic with 1-4 unknown words by
// enumerating wordlist combinations, filtering on the BIP-39 checksum, and
// deriving addresses until one matches the known address.
//
// The phrase reaches the command three ways (see ../secret-input.ts): the
// legacy --phrase flag (argv leaks via ps aux + shell history), a file, or
// stdin. Exactly one source is required. File/stdin content is whitespace-
// trimmed only at the ends — interior "?" unknown-word markers are preserved
// verbatim. The OPTIONAL passphrase gets the same three sources
// (--passphrase / --passphrase-file / --passphrase-stdin); supplying none is
// fine and no source at all is the common case.
//
// SECURITY (guide §8.4): the recovered mnemonic goes to the TERMINAL ONLY via
// `logger.reportSecret` — never to a log file, and never carried in the
// returned {@link SeedRecoverOutcome} (boolean `mnemonicRecovered` only).
// The known address is client-provided; it is never fetched from an API.

import { Command } from "commander";
import { green, red, gray } from "../colors.js";
import { mnemonicToSeedSync } from "bip39";

import { recoverSeed } from "../../seed-recover/engine.js";
import { deriveAddresses, validateCoin } from "../../seed-recover/derive.js";
import { buildContextFromCommand } from "../context.js";
import { resolveSecretInput } from "../secret-input.js";

import type { CliContext } from "../context.js";

export interface SeedRecoverInput {
  /** Raw partial phrase; unknown words marked with "?". */
  phrase: string;
  /** Known address derived from the mnemonic (verification oracle). */
  address: string;
  /** btc | eth | cosmos. */
  coin: string;
  /** Raw comma-separated 1-indexed unknown positions (optional). */
  positions?: string;
  /** BIP-39 passphrase (25th word), if any. */
  passphrase?: string;
  /** GPU (hashcat) fast-path; undefined/true = enabled, false = CPU-only. */
  gpu?: boolean;
  ctx: CliContext;
}

export interface SeedRecoverOutcome {
  ok: boolean;
  found: boolean;
  /** Whether the mnemonic was recovered (boolean only — never the value). */
  mnemonicRecovered: boolean;
  /** Total wordlist combinations checksum-tested. */
  candidatesTested: number;
  elapsedMs: number;
  reportLines: string[];
  error?: string;
}

/** Parse "3,7" into [3, 7]; undefined/empty returns undefined. Throws on garbage. */
function parsePositions(raw: string | undefined): number[] | undefined {
  if (raw === undefined || raw.trim() === "") return undefined;
  const out: number[] = [];
  for (const part of raw.split(",")) {
    const trimmed = part.trim();
    if (trimmed === "") continue;
    const n = Number(trimmed);
    if (!Number.isInteger(n) || n < 1) {
      throw new Error(
        `invalid --positions value "${trimmed}" — expected 1-indexed comma-separated integers`
      );
    }
    out.push(n);
  }
  return out.length > 0 ? out : undefined;
}

/** Count unknown words (from --positions or "?" markers) for the search-space line. */
function countUnknowns(words: string[], positions: number[] | undefined): number {
  if (positions !== undefined) return positions.length;
  return words.filter((w) => w === "?").length;
}

/**
 * Run the seed-recover command: parse the partial phrase, run the recovery
 * engine, and print status + the recovered mnemonic to the terminal ONLY.
 */
export async function runSeedRecover(input: SeedRecoverInput): Promise<SeedRecoverOutcome> {
  const { ctx } = input;
  const { logger } = ctx;
  const lines: string[] = [];

  const emit = (line: string): void => {
    lines.push(line);
    logger.report(line);
  };

  const fail = (message: string): SeedRecoverOutcome => {
    logger.error(message);
    emit(red(message));
    return {
      ok: false,
      found: false,
      mnemonicRecovered: false,
      candidatesTested: 0,
      elapsedMs: 0,
      reportLines: lines,
      error: message,
    };
  };

  // 1. Parse inputs (fail fast, before any candidate work).
  const words = input.phrase.split(/\s+/).filter((w) => w.length > 0);
  let positions: number[] | undefined;
  let coin: ReturnType<typeof validateCoin>;
  try {
    positions = parsePositions(input.positions);
    coin = validateCoin(input.coin);
  } catch (err) {
    return fail(`seed-recover: ${(err as Error).message}`);
  }

  const unknowns = countUnknowns(words, positions);
  emit(
    green(
      `seed-recover: ${unknowns} unknown word(s) -> ${2048 ** unknowns} candidate combination(s), verifying against ${coin} address ${input.address}`
    )
  );

  // 2. Run the engine. Progress lines are NON-sensitive (counts + timing only).
  let lastProgressLog = 0;
  let result;
  try {
    result = await recoverSeed({
      phrase: words,
      knownAddress: input.address,
      coin,
      positions,
      passphrase: input.passphrase,
      gpu: input.gpu !== false,
      onProgress: (p) => {
        const now = Date.now();
        if (now - lastProgressLog >= 1000) {
          lastProgressLog = now;
          logger.info(
            `seed-recover: tested ${p.examined} candidates, ${p.valid} checksum-valid, ` +
              `${p.verified} derived, elapsed ${(p.elapsedMs / 1000).toFixed(1)}s`
          );
        }
      },
    });
  } catch (err) {
    return fail(`seed-recover: ${(err as Error).message}`);
  }

  // 3. Summary logging (safe for a log file — no secrets).
  logger.info(
    `seed-recover: tested ${result.candidatesTested} candidates in ${result.elapsedMs}ms found=${result.found}`
  );

  if (!result.found || result.mnemonic === null) {
    emit(red(`not recovered — no candidate derived ${coin} address ${input.address}`));
    return {
      ok: true,
      found: false,
      mnemonicRecovered: false,
      candidatesTested: result.candidatesTested,
      elapsedMs: result.elapsedMs,
      reportLines: lines,
    };
  }

  // 4. FOUND — print the verification line, then the secret (terminal only).
  emit(green(`✓ RECOVERED mnemonic (verified against ${input.address})`));
  logger.reportSecret(`  mnemonic (terminal only): ${result.mnemonic}`);

  // Derived addresses are NOT secrets: show the first index of every path.
  try {
    const seed = mnemonicToSeedSync(result.mnemonic, input.passphrase ?? "");
    for (const derived of deriveAddresses(seed, coin, 1)) {
      emit(gray(`  derived ${coin} (${derived.format} ${derived.path}): ${derived.address}`));
    }
  } catch {
    // Display-only: a derivation hiccup must not undo the recovery.
  }

  return {
    ok: true,
    found: true,
    mnemonicRecovered: true,
    candidatesTested: result.candidatesTested,
    elapsedMs: result.elapsedMs,
    reportLines: lines,
  };
}

/**
 * Register `recover seed-recover (--phrase ... | --phrase-file <path> |
 * --phrase-stdin) --address ... --coin ...` [--positions "3,7"]
 * [--passphrase <pw> | --passphrase-file <path> | --passphrase-stdin]
 * [--no-gpu].
 */
export function registerSeedRecover(program: Command): void {
  program
    .command("seed-recover")
    .description(
      "Recover a BIP-39 mnemonic with 1-4 unknown words, verified against a known address"
    )
    .option(
      "--phrase <phrase>",
      'partial mnemonic, unknown words marked "?" (e.g. "fortune ? kiss bottom dream obey repair legal actress hurdle offer dry"). NOTE: argv is visible in ps aux and lands in shell history — prefer --phrase-file or --phrase-stdin'
    )
    .option(
      "--phrase-file <path>",
      "read the partial phrase from a file instead of argv (recommended; chmod 600 so only your user can read it; trailing whitespace is trimmed, interior ? markers preserved)"
    )
    .option(
      "--phrase-stdin",
      "read the partial phrase from stdin instead of argv (e.g. printf '%s' \"...\" | recover seed-recover --phrase-stdin; trailing whitespace is trimmed, interior ? markers preserved)"
    )
    .requiredOption("--address <addr>", "known address derived from this mnemonic (the oracle)")
    .requiredOption("--coin <coin>", "chain to derive: btc | eth | cosmos")
    .option(
      "--positions <list>",
      "1-indexed positions of unknown words (default: inferred from ? markers)"
    )
    .option(
      "--passphrase <pw>",
      "BIP-39 passphrase (25th word), if the wallet used one. NOTE: argv is visible in ps aux and lands in shell history — prefer --passphrase-file or --passphrase-stdin"
    )
    .option(
      "--passphrase-file <path>",
      "read the passphrase from a file instead of argv (recommended; chmod 600 so only your user can read it; trailing whitespace is trimmed)"
    )
    .option(
      "--passphrase-stdin",
      "read the passphrase from stdin instead of argv (e.g. printf '%s' \"...\" | recover seed-recover --passphrase-stdin; trailing whitespace is trimmed)"
    )
    .option("--no-gpu", "disable GPU acceleration (seed recovery is CPU-only today)")
    .action((opts: Record<string, unknown>, command: Command) => {
      const ctx = buildContextFromCommand(command);
      const secret = resolveSecretInput({
        command: "seed-recover",
        name: "phrase",
        direct: typeof opts.phrase === "string" ? opts.phrase : undefined,
        file: typeof opts.phraseFile === "string" ? opts.phraseFile : undefined,
        stdin: opts.phraseStdin === true,
      });
      if (!secret.ok) {
        ctx.logger.error(secret.error);
        process.exitCode = 1;
        return;
      }
      // The passphrase is OPTIONAL: with no source given it stays undefined.
      // With one or more, the resolver enforces the same exclusivity/trim/
      // error semantics as the phrase family.
      const passDirect = typeof opts.passphrase === "string" ? opts.passphrase : undefined;
      const passFile =
        typeof opts.passphraseFile === "string" ? opts.passphraseFile : undefined;
      const passStdin = opts.passphraseStdin === true;
      let passphrase: string | undefined;
      if (passDirect !== undefined || passFile !== undefined || passStdin) {
        const pass = resolveSecretInput({
          command: "seed-recover",
          name: "passphrase",
          direct: passDirect,
          file: passFile,
          stdin: passStdin,
        });
        if (!pass.ok) {
          ctx.logger.error(pass.error);
          process.exitCode = 1;
          return;
        }
        passphrase = pass.value;
      }
      return runSeedRecover({
        phrase: secret.value,
        address: String(opts.address),
        coin: String(opts.coin),
        positions: typeof opts.positions === "string" ? opts.positions : undefined,
        passphrase,
        gpu: opts.gpu !== false,
        ctx,
      })
        .then(() => undefined)
        .catch((err: Error) => {
          ctx.logger.error(`seed-recover: ${err.message}`);
          process.exitCode = 1;
        });
    });
}