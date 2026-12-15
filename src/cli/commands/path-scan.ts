// `recover path-scan (--mnemonic "word1 ... wordN" | --mnemonic-file <path> |
//   --mnemonic-stdin) [--passphrase <pw> | --passphrase-file <path> |
//   --passphrase-stdin] [--coin <btc|eth|cosmos|sol|all>] [--depth <n>]`
//
// OFFLINE ONLY. Derives addresses across ALL standard derivation paths for
// the mnemonic (and optional passphrase) and prints them grouped by coin and
// scheme, so the user can check them against a block explorer manually —
// this command never contacts the network.
//
// The mnemonic reaches the command three ways (see ../secret-input.ts): the
// legacy --mnemonic flag (argv leaks via ps aux + shell history), a file, or
// stdin. Exactly one source is required. The OPTIONAL passphrase gets the
// same three sources (--passphrase / --passphrase-file / --passphrase-stdin);
// supplying none is fine and no source at all is the common case.
//
// SECURITY (guide §8.4): the mnemonic and passphrase are secrets and are NEVER
// printed or logged; the derived addresses are NOT secrets and print to the
// terminal via `logger.report`. Nothing is written to any file.

import { Command } from "commander";
import { mnemonicToSeedSync, validateMnemonic } from "bip39";
import { green, red, gray } from "../colors.js";

import { scanDerivationPaths, type PathScanGroup } from "../../seed-recover/path-scanner.js";
import { buildContextFromCommand } from "../context.js";
import { resolveSecretInput } from "../secret-input.js";

import type { CliContext } from "../context.js";

export interface PathScanInput {
  /** Full BIP-39 mnemonic (the secret — never printed). */
  mnemonic: string;
  /** BIP-39 passphrase (25th word), if any (the secret — never printed). */
  passphrase?: string;
  /** btc | eth | cosmos | sol | all (default: all). */
  coin: string;
  /** Address indices per path (default 5). */
  depth: number;
  ctx: CliContext;
}

export interface PathScanOutcome {
  ok: boolean;
  /** The derived groups (addresses are not secret). */
  groups: PathScanGroup[];
  reportLines: string[];
  error?: string;
}

/** Display label per coin group heading. */
const COIN_LABELS: Record<string, string> = {
  btc: "BTC",
  eth: "ETH",
  cosmos: "Cosmos",
  sol: "Solana",
};

/**
 * Run the path-scan command: derive addresses for every standard path and
 * print them grouped by coin + scheme (terminal only).
 */
export async function runPathScan(input: PathScanInput): Promise<PathScanOutcome> {
  const { ctx } = input;
  const { logger } = ctx;
  const lines: string[] = [];

  const emit = (line: string): void => {
    lines.push(line);
    logger.report(line);
  };

  const fail = (message: string): PathScanOutcome => {
    logger.error(message);
    emit(red(message));
    return { ok: false, groups: [], reportLines: lines, error: message };
  };

  if (!validateMnemonic(input.mnemonic)) {
    return fail("path-scan: invalid mnemonic — not a valid BIP-39 phrase (check the words)");
  }

  let groups: PathScanGroup[];
  try {
    const seed = mnemonicToSeedSync(input.mnemonic, input.passphrase ?? "");
    groups = scanDerivationPaths(seed, { coin: input.coin, depth: input.depth });
  } catch (err) {
    return fail(`path-scan: ${(err as Error).message}`);
  }

  emit(
    green(
      `path-scan: derivation paths for mnemonic (first ${input.depth} address indices per path):`
    )
  );
  for (const group of groups) {
    emit("");
    emit(green(`${COIN_LABELS[group.coin] ?? group.coin} — ${group.scheme}`));
    for (const derived of group.addresses) {
      emit(gray(`  ${derived.path}  →  ${derived.address}  (${derived.format})`));
    }
  }

  return { ok: true, groups, reportLines: lines };
}

/**
 * Register `recover path-scan (--mnemonic "..." | --mnemonic-file <path> |
 * --mnemonic-stdin) [--passphrase <pw> | --passphrase-file <path> |
 * --passphrase-stdin] [--coin <btc|eth|cosmos|sol|all>] [--depth <n>]`.
 */
export function registerPathScan(program: Command): void {
  program
    .command("path-scan")
    .description(
      "Derive addresses across ALL standard derivation paths for a mnemonic (offline; check them against a block explorer)"
    )
    .option(
      "--mnemonic <phrase>",
      "the full BIP-39 mnemonic (secret; never printed). NOTE: argv is visible in ps aux and lands in shell history — prefer --mnemonic-file or --mnemonic-stdin"
    )
    .option(
      "--mnemonic-file <path>",
      "read the mnemonic from a file instead of argv (recommended; chmod 600 so only your user can read it; trailing whitespace is trimmed)"
    )
    .option(
      "--mnemonic-stdin",
      "read the mnemonic from stdin instead of argv (e.g. printf '%s' \"...\" | recover path-scan --mnemonic-stdin; trailing whitespace is trimmed)"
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
      "read the passphrase from stdin instead of argv (e.g. printf '%s' \"...\" | recover path-scan --passphrase-stdin; trailing whitespace is trimmed)"
    )
    .option("--coin <coin>", "chain to scan: btc | eth | cosmos | sol | all", "all")
    .option("--depth <n>", "address indices to derive per path (default 5)", "5")
    .action((opts: Record<string, unknown>, command: Command) => {
      const ctx = buildContextFromCommand(command);
      const secret = resolveSecretInput({
        command: "path-scan",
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
      // The passphrase is OPTIONAL: with no source given it stays undefined.
      // With one or more, the resolver enforces the same exclusivity/trim/
      // error semantics as the mnemonic family.
      const passDirect = typeof opts.passphrase === "string" ? opts.passphrase : undefined;
      const passFile =
        typeof opts.passphraseFile === "string" ? opts.passphraseFile : undefined;
      const passStdin = opts.passphraseStdin === true;
      let passphrase: string | undefined;
      if (passDirect !== undefined || passFile !== undefined || passStdin) {
        const pass = resolveSecretInput({
          command: "path-scan",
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
      return runPathScan({
        mnemonic: secret.value,
        passphrase,
        coin: String(opts.coin),
        depth: Number(opts.depth),
        ctx,
      })
        .then(() => undefined)
        .catch((err: Error) => {
          ctx.logger.error(`path-scan: ${err.message}`);
          process.exitCode = 1;
        });
    });
}