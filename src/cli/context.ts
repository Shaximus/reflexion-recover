// The per-invocation CLI context: global flags + an injectable output sink.
//
// OFFLINE ONLY. A command handler builds a context from the global flags
// (`--verbose`, `--log-file`, `--session-dir`) and an output stream. In the
// real CLI the stream is process.stdout; in tests it is an in-memory sink so
// output can be captured and asserted without spawning a process.

import { type Command } from "commander";

import type { Logger } from "./logger.js";
import { createLogger } from "./logger.js";

/** The global flags registered on the program (commander `optsWithGlobals`). */
export interface CliGlobalOpts {
  verbose?: boolean;
  logFile?: string;
  sessionDir?: string;
}

/** Everything a command handler needs from the environment. */
export interface CliContext {
  verbose: boolean;
  logFile: string | null;
  sessionDir: string | null;
  /** Terminal sink (stdout in the CLI; a capturable stream in tests). */
  out: NodeJS.WritableStream;
  logger: Logger;
}

/** Build a {@link CliContext} from the global flags + an output sink. */
export function createContext(
  globalOpts: CliGlobalOpts,
  out: NodeJS.WritableStream
): CliContext {
  const logger = createLogger({
    verbose: globalOpts.verbose === true,
    logFile: globalOpts.logFile ?? null,
    out,
  });
  return {
    verbose: globalOpts.verbose === true,
    logFile: globalOpts.logFile ?? null,
    sessionDir: globalOpts.sessionDir ?? null,
    out,
    logger,
  };
}

/**
 * Build a {@link CliContext} for a commander action handler, reading the
 * inherited global options off the command. Used by every `registerX`.
 */
export function buildContextFromCommand(command: Command): CliContext {
  // commander types this generically; the global flags are ours.
  const globals = command.optsWithGlobals() as unknown as CliGlobalOpts;
  return createContext(globals, process.stdout);
}
