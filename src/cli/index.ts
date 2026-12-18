// The `recover` CLI program.
//
// OFFLINE ONLY: every command is pure local crypto / file I/O — the program
// makes no network calls anywhere.
//
// Global flags:
//   -v, --verbose          extra (non-sensitive) detail to the terminal
//   --log-file <path>      append a NON-sensitive log (never a password/mnemonic)
//   --session-dir <dir>    where checkpoints / reports live
//
// Subcommands (the operator entry points, guide §3):
//   recover identify <file>
//   recover crack <wallet-file> <profile-file>
//   recover seed-recover --phrase "<partial mnemonic>" --address <addr> --coin <c>
//   recover passphrase-crack --mnemonic "<phrase>" --address <addr> --coin <c> --profile <profile.json>
//   recover path-scan --mnemonic "<phrase>" [--coin <btc|eth|cosmos|sol|all>] [--depth <n>]
//     (the three secret-carrying commands above also accept --phrase-file/--phrase-stdin
//      and --mnemonic-file/--mnemonic-stdin so the secret never lands in argv; see
//      src/cli/secret-input.ts)
//   recover brain-crack --address <addr> --coin <btc|eth> --profile <profile.json>
//   recover decrypt <wallet-file> --password <pw>
//   recover intake --output <profile.json>
//   recover forensics <image>       (carve wallet fragments)
//   recover artifacts <paths...>     (scan browser/clipboard/shell/export/note artifacts)
//   recover key-forensics --mode <wif-repair|xprv-repair|nonce-reuse|bip85>
//   recover solana --keypair <file|base58-string> [--out <keypair.json>]
//     (Solana keypair import — no password; emits the Phantom-format private key)
//   recover report <session-dir>   (client deliverable; md + .enc, pdf optional)
//   recover wipe <session-dir>     (shred the session dir; --dry-run to preview)
//   recover xray list|check|run|status|report|resolve-irk|correlate
//     (Network X-Ray workflows — passive capture + measurement, blueprint v3 X7)

import { Command } from "commander";

import { registerIdentify } from "./commands/identify.js";
import { registerCrack } from "./commands/crack.js";
import { registerSeedRecover } from "./commands/seed-recover.js";
import { registerPassphraseCrack } from "./commands/passphrase-crack.js";
import { registerPathScan } from "./commands/path-scan.js";
import { registerBrainCrack } from "./commands/brain-crack.js";
import { registerDecrypt } from "./commands/decrypt.js";
import { registerIntake } from "./commands/intake.js";
import { registerForensics } from "./commands/forensics.js";
import { registerArtifacts } from "./commands/artifacts.js";
import { registerKeyForensics } from "./commands/key-forensics.js";
import { registerSolana } from "./commands/solana.js";
import { registerReport } from "./commands/report.js";
import { registerWipe } from "./commands/wipe.js";
import { registerXray } from "./commands/xray.js";

/** Build the fully-wired commander program (used by the entry point and tests). */
export function buildProgram(): Command {
  const program = new Command();
  program
    .name("recover")
    .description("Offline crypto-wallet password recovery toolkit")
    .version("1.0.0")
    .option("-v, --verbose", "verbose (non-sensitive) output")
    .option("--log-file <path>", "append a NON-sensitive log to this file")
    .option("--session-dir <dir>", "session directory (checkpoints, reports)")
    .showHelpAfterError();

  registerIdentify(program);
  registerCrack(program);
  registerSeedRecover(program);
  registerPassphraseCrack(program);
  registerPathScan(program);
  registerBrainCrack(program);
  registerDecrypt(program);
  registerIntake(program);
  registerForensics(program);
  registerArtifacts(program);
  registerKeyForensics(program);
  registerSolana(program);
  registerReport(program);
  registerWipe(program);
  registerXray(program);

  return program;
}

/** Parse argv and run. Called by src/index.ts (the entry point). */
export function main(argv: string[] = process.argv): void {
  const program = buildProgram();
  void program.parseAsync(argv).catch((err: unknown) => {
    // commander already prints a helpful error for most issues.
    if (!(err instanceof Error)) throw err;
    process.exitCode = 1;
  });
}
