// `recover crack <wallet-file> <profile-file> [--workers N] [--max-candidates N]`
//
// OFFLINE ONLY. Runs the cracking engine against a password profile and, on a
// verified match, routes the found password to the full decryption chain.
//
// SECURITY (guide §8.4): the found password and any recovered mnemonic are
// written to the TERMINAL ONLY via `logger.reportSecret` — never to a log
// file. The returned {@link CrackOutcome} carries the found password as an
// additive optional field (the UI vault surface consumes it); the CLI itself
// never reads it.
//
// NOTE: the engine's own ProgressRenderer paints the live progress bar to the
// terminal. Everything this command adds on top is summary logging (candidate
// counts, timing, throughput) which is safe for a log file.

import { Command } from "commander";
import { green, red, gray, yellow } from "../colors.js";

import { detectWallet } from "../../identify/index.js";
import { getPlugin } from "../../identify/registry.js";
import { crack } from "../../crack/index.js";
import { decryptWallet } from "../../decrypt/index.js";
import { buildContextFromCommand } from "../context.js";

import type { CliContext } from "../context.js";
import type { CrackOptions } from "../../types/candidate.js";
import type { WalletParams } from "../../types/wallet.js";

export interface CrackInput {
  walletFile: string;
  profileFile: string;
  workers?: number;
  maxCandidates?: number;
  /** GPU (hashcat) fast-path; undefined/true = enabled, false = CPU-only. */
  gpu?: boolean;
  /** Cooperative cancellation (UI job runner); the CLI passes none. */
  shouldCancel?: () => boolean;
  /**
   * Progress seam (additive — the CLI passes none): called with the running
   * verified-candidate count after each batch, threaded into the engine.
   */
  onProgress?: (p: { candidatesTested: number }) => void;
  ctx: CliContext;
}

export interface CrackOutcome {
  ok: boolean;
  found: boolean;
  /** Whether the password was recovered (boolean only — never the value). */
  passwordRecovered: boolean;
  /** Whether the full decryption produced a mnemonic (boolean only). */
  mnemonicRecovered: boolean;
  candidatesTested: number;
  elapsedMs: number;
  throughput: number;
  reportLines: string[];
  error?: string;
  /** The found password — additive, set only on a found match. CLI never reads it. */
  password?: string | null;
  /** True when the engine stopped early because `shouldCancel()` returned true. */
  cancelled?: boolean;
}

/**
 * Run the crack command. Detects the wallet, loads the profile, cracks it,
 * and — on a found match — routes the password to the decryption chain.
 */
export async function runCrack(input: CrackInput): Promise<CrackOutcome> {
  const { walletFile, profileFile, ctx } = input;
  const { logger, sessionDir } = ctx;
  const lines: string[] = [];

  const emit = (line: string): void => {
    lines.push(line);
    logger.report(line);
  };

  // 1. Classify + resolve the plugin.
  const detection = detectWallet({ kind: "path", path: walletFile });
  if (detection.type === "unknown" || detection.confidence <= 0.5) {
    const message = `crack: cannot process "${walletFile}" — unrecognized wallet`;
    logger.error(message);
    emit(red(message));
    return {
      ok: false,
      found: false,
      passwordRecovered: false,
      mnemonicRecovered: false,
      candidatesTested: 0,
      elapsedMs: 0,
      throughput: 0,
      reportLines: lines,
      error: message,
    };
  }

  let plugin;
  try {
    plugin = getPlugin(detection.type);
  } catch {
    const message = `crack: no plugin registered for "${detection.type}"`;
    logger.error(message);
    emit(red(message));
    return {
      ok: false,
      found: false,
      passwordRecovered: false,
      mnemonicRecovered: false,
      candidatesTested: 0,
      elapsedMs: 0,
      throughput: 0,
      reportLines: lines,
      error: message,
    };
  }

  // 2. Build cracking options. `--session-dir` (if set) is where the resume
  //    checkpoint lands; otherwise the engine defaults it beside the wallet.
  const resumeFrom = sessionDir ? `${sessionDir}/crack-checkpoint.json` : null;
  const options: CrackOptions = {
    walletFile,
    profileFile,
    workers: input.workers ?? 0,
    maxCandidates: input.maxCandidates ?? 0,
    // 0 => engine applies sane production defaults.
    batchSize: 0,
    checkpointInterval: 0,
    resumeFrom,
    gpu: input.gpu !== false,
    shouldCancel: input.shouldCancel,
    onProgress: input.onProgress,
  };

  emit(green(`cracking ${walletFile} with profile ${profileFile}`));
  if (input.workers) logger.info(`crack: workers=${input.workers}`);
  if (input.maxCandidates) logger.info(`crack: maxCandidates=${input.maxCandidates}`);

  // 3. Run the engine. The engine prints the live progress bar itself.
  const result = await crack(options, plugin);

  // 4. Summary logging (safe for a log file — no secrets).
  logger.info(
    `crack: tested ${result.candidatesTested} candidates in ${result.elapsedMs}ms ` +
      `(${Math.round(result.throughput)} cand/s) found=${result.found}`
  );

  if (!result.found || result.password === null) {
    if (result.cancelled === true) {
      emit(red("cancelled — stopped at batch boundary"));
    } else {
      emit(red("not recovered — no candidate verified"));
    }
    return {
      ok: true,
      found: false,
      passwordRecovered: false,
      mnemonicRecovered: false,
      candidatesTested: result.candidatesTested,
      elapsedMs: result.elapsedMs,
      throughput: result.throughput,
      reportLines: lines,
      ...(result.cancelled === true ? { cancelled: true } : {}),
    };
  }

  // 5. FOUND — route to the full decryption chain (guide §5.7).
  emit(green(`✓ FOUND a password (verified by ${plugin.displayName} MAC check)`));
  // Terminal only. The password is the secret that was cracked — never logged.
  logger.reportSecret(`  password (terminal only): ${result.password}`);

  let mnemonicRecovered = false;
  try {
    const params: WalletParams = plugin.parse({ kind: "path", path: walletFile });
    const decrypted = await decryptWallet(result.password, params, plugin);
    if (decrypted.mnemonic) {
      mnemonicRecovered = true;
      // Terminal only.
      logger.reportSecret(`  recovered mnemonic (terminal only): ${decrypted.mnemonic}`);
      for (const addr of decrypted.addresses) {
        emit(gray(`  derived ${addr.chain}: ${addr.address}`));
      }
      emit(
        yellow(
          "  confirm with: recover decrypt --expected-address <your-address> (offline)"
        )
      );
    } else if (decrypted.privateKeys.length > 0) {
      // Non-HD secret material (e.g. Aegis OTP seeds) — terminal only (§8.4).
      emit(green(`  recovered ${decrypted.privateKeys.length} stored secret(s) from the vault`));
      for (const secret of decrypted.privateKeys) {
        logger.reportSecret(`  recovered secret (terminal only): ${secret}`);
      }
    } else {
      emit(red("  password found but full decryption produced no recoverable material"));
    }
  } catch (err) {
    // Decryption routing is best-effort; the password itself is still the win.
    logger.warn(`crack: decryption routing failed: ${(err as Error).message}`);
  }

  return {
    ok: true,
    found: true,
    passwordRecovered: true,
    mnemonicRecovered,
    candidatesTested: result.candidatesTested,
    elapsedMs: result.elapsedMs,
    throughput: result.throughput,
    reportLines: lines,
    // Additive: the UI vault surface reads this; the CLI never does.
    password: result.password,
  };
}

/** Register `recover crack <wallet-file> <profile-file> [--workers N] [--max-candidates N]`. */
export function registerCrack(program: Command): void {
  program
    .command("crack")
    .description("Crack a wallet password from a password profile")
    .argument("<wallet-file>", "path to the wallet file")
    .argument("<profile-file>", "path to a PasswordProfile JSON")
    .option("-w, --workers <n>", "number of worker threads", (v: string) => parseInt(v, 10))
    .option("-m, --max-candidates <n>", "cap on candidates tested", (v: string) => parseInt(v, 10))
    .option("--no-gpu", "disable GPU acceleration (force CPU-only)")
    .action(
      (
        walletFile: string,
        profileFile: string,
        opts: Record<string, unknown>,
        command: Command
      ) => {
        const ctx = buildContextFromCommand(command);
        void runCrack({
          walletFile,
          profileFile,
          workers: typeof opts.workers === "number" ? opts.workers : undefined,
          maxCandidates:
            typeof opts["max-candidates"] === "number" ? (opts["max-candidates"] as number) : undefined,
          gpu: opts.gpu !== false,
          ctx,
        }).catch((err: Error) => {
          ctx.logger.error(`crack: ${err.message}`);
          process.exitCode = 1;
        });
      }
    );
}
