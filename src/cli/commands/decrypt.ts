// `recover decrypt <wallet-file> --password <pw> [--expected-address <addr>]`
//
// OFFLINE ONLY. Runs the recovery confirmation chain (guide §5.7): full
// decryption plus, when an expected address is supplied, the independent
// secondary re-derivation that rejects false positives.
//
// SECURITY (guide §8.4): the recovered mnemonic / password are written to the
// TERMINAL ONLY via `logger.reportSecret`. They are NEVER written to a log
// file. The CLI ignores the additive `mnemonic` field on {@link DecryptResult};
// it exists for server adapters (ui) that need the recovered value in
// memory. `--expected-address` is a client-provided value; it is never
// fetched from a blockchain API.

import { Command } from "commander";
import { green, yellow, red, gray } from "../colors.js";

import { detectWallet } from "../../identify/index.js";
import { getPlugin } from "../../identify/registry.js";
import { confirmRecovery, decryptWallet, canIndependentlyVerify } from "../../decrypt/index.js";
import { buildContextFromCommand } from "../context.js";

import type { CliContext } from "../context.js";
import type { WalletParams } from "../../types/wallet.js";

export interface DecryptInput {
  walletFile: string;
  password: string;
  /** Optional client-provided address to independently verify against. */
  expectedAddress?: string;
  ctx: CliContext;
}

export interface DecryptResult {
  ok: boolean;
  /** True only after independent re-derivation matched (guide §5.7). */
  confirmed: boolean;
  status: "confirmed" | "not_confirmed" | "error";
  /** Whether an independent verification was performed (requires --expected-address). */
  verified: boolean;
  verificationDetails: string;
  /** The client-provided expected address, if any (non-sensitive). */
  address: string | null;
  /** Whether a mnemonic was recovered (boolean only — never the value). */
  recovered: boolean;
  /**
   * The recovered mnemonic value, when one was recovered (additive; the CLI
   * ignores it — terminal reporting stays via logger.reportSecret, guide §8.4).
   */
  mnemonic?: string | null;
  reportLines: string[];
  error?: string;
}

/**
 * Run the decrypt command. Parses the wallet, confirms recovery (with or
 * without an independent address check), and prints status + the recovered
 * secret to the terminal ONLY.
 */
export async function runDecrypt(input: DecryptInput): Promise<DecryptResult> {
  const { walletFile, password, expectedAddress, ctx } = input;
  const { logger } = ctx;
  const lines: string[] = [];
  const address = expectedAddress ?? null;

  const emit = (line: string): void => {
    lines.push(line);
    logger.report(line);
  };

  // 1. Classify + resolve the plugin.
  const detection = detectWallet({ kind: "path", path: walletFile });
  if (detection.type === "unknown" || detection.confidence <= 0.5) {
    const message = `decrypt: cannot process "${walletFile}" — unrecognized wallet`;
    logger.error(message);
    emit(red(message));
    return {
      ok: false,
      confirmed: false,
      status: "error",
      verified: false,
      verificationDetails: message,
      address,
      recovered: false,
      reportLines: lines,
      error: message,
    };
  }

  let params: WalletParams;
  try {
    const plugin = getPlugin(detection.type);
    params = plugin.parse({ kind: "path", path: walletFile });
  } catch (err) {
    const message = `decrypt: ${(err as Error).message}`;
    logger.error(message);
    emit(red(message));
    return {
      ok: false,
      confirmed: false,
      status: "error",
      verified: false,
      verificationDetails: message,
      address,
      recovered: false,
      reportLines: lines,
      error: message,
    };
  }

  // 2. Recovery. With an expected address this is the full confirmation chain
  //    (false-positive gate); without it we can only decrypt, not verify.
  //    Types with no mnemonic→address path (aegis, bip38) skip the gate: for
  //    AEAD-tagged vaults the GCM tag itself already proves the password.
  if (address !== null && !canIndependentlyVerify(detection.type)) {
    emit(
      yellow(
        `  note: ${detection.type} has no mnemonic→address path — ignoring --expected-address`
      )
    );
  }
  if (address !== null && canIndependentlyVerify(detection.type)) {
    const out = await confirmRecovery(password, params, pluginForType(detection.type), address);
    if (out.confirmed) {
      emit(green(`✓ CONFIRMED — recovery verified against ${address}`));
      emit(green(`  ${out.verification.details}`));
      // Terminal-only: the recovered secret. Never logged (guide §8.4).
      if (out.result.mnemonic) {
        logger.reportSecret(`  recovered mnemonic (terminal only): ${out.result.mnemonic}`);
      }
      for (const addr of out.result.addresses) {
        emit(gray(`  derived ${addr.chain}: ${addr.address}`));
      }
      return {
        ok: true,
        confirmed: true,
        status: "confirmed",
        verified: true,
        verificationDetails: out.verification.details,
        address,
        recovered: out.result.mnemonic !== null,
        mnemonic: out.result.mnemonic,
        reportLines: lines,
      };
    }
    emit(red(`✗ NOT CONFIRMED — ${out.verification.details}`));
    return {
      ok: true,
      confirmed: false,
      status: "not_confirmed",
      verified: true,
      verificationDetails: out.verification.details,
      address,
      recovered: false,
      reportLines: lines,
    };
  }

  // 3. No expected address: decrypt only (cannot independently verify).
  const result = await decryptWallet(password, params, pluginForType(detection.type));
  if (result.mnemonic) {
    emit(yellow("⚠ decrypted but NOT independently verified (no --expected-address)"));
    emit(yellow("  run `recover decrypt --expected-address <addr>` to confirm"));
    // Terminal-only secret.
    logger.reportSecret(`  recovered mnemonic (terminal only): ${result.mnemonic}`);
    for (const addr of result.addresses) {
      emit(gray(`  derived ${addr.chain}: ${addr.address}`));
    }
    return {
      ok: true,
      confirmed: false,
      status: "not_confirmed",
      verified: false,
      verificationDetails: "no expected address provided — verification skipped",
      address: null,
      recovered: true,
      mnemonic: result.mnemonic,
      reportLines: lines,
    };
  }

  // Non-HD secret material (e.g. Aegis OTP seeds — mnemonic is null by design).
  if (result.privateKeys.length > 0) {
    emit(yellow("⚠ decrypted but NOT independently verified (no --expected-address)"));
    emit(gray(`  ${result.privateKeys.length} stored secret(s) recovered`));
    // Terminal only (guide §8.4) — never logged.
    for (const secret of result.privateKeys) {
      logger.reportSecret(`  recovered secret (terminal only): ${secret}`);
    }
    return {
      ok: true,
      confirmed: false,
      status: "not_confirmed",
      verified: false,
      verificationDetails: "no expected address provided — verification skipped",
      address: null,
      recovered: true,
      reportLines: lines,
    };
  }

  emit(red("✗ decryption failed — password did not produce a valid result"));
  return {
    ok: true,
    confirmed: false,
    status: "not_confirmed",
    verified: false,
    verificationDetails: "decryption failed",
    address: null,
    recovered: false,
    reportLines: lines,
  };
}

/** Resolve the plugin for a detected (non-unknown) type. */
function pluginForType(type: Parameters<typeof getPlugin>[0]) {
  return getPlugin(type);
}

/** Register `recover decrypt <wallet-file> --password <pw> [--expected-address <addr>]`. */
export function registerDecrypt(program: Command): void {
  program
    .command("decrypt")
    .description("Decrypt/confirm a wallet with a password (and optionally verify an address)")
    .argument("<wallet-file>", "path to the wallet file")
    .requiredOption("--password <pw>", "the candidate password")
    .option("--expected-address <addr>", "client-provided address to verify against (offline)")
    .action((walletFile: string, opts: Record<string, unknown>, command: Command) => {
      const ctx = buildContextFromCommand(command);
      void runDecrypt({
        walletFile,
        password: String(opts.password),
        expectedAddress: typeof opts.expectedAddress === "string" ? opts.expectedAddress : undefined,
        ctx,
      }).catch((err: Error) => {
        ctx.logger.error(`decrypt: ${err.message}`);
        process.exitCode = 1;
      });
    });
}
