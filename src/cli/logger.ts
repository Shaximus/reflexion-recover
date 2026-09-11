// CLI logging + terminal-report helper.
//
// OFFLINE ONLY: this module performs NO network calls.
//
// The single invariant enforced here (guide §8.4) is that a FOUND password or
// recovered mnemonic is NEVER written to a log file — only to the terminal.
//
//   - `report`       : human-readable terminal output (the recovery report).
//   - `reportSecret` : sensitive terminal output ONLY (password / mnemonic).
//                      This is the ONLY path that may carry secret material, and
//                      it never touches the log file.
//   - `info/warn/`   : verbose terminal output (when --verbose) AND log file.
//     `error`        : terminal output AND log file.
//
// `info`/`warn`/`error` may only ever be handed NON-sensitive text: candidate
// counts, timing, status, and client-provided addresses. Never a password or
// mnemonic.

import { appendFileSync } from "node:fs";

export interface LoggerOptions {
  /** Whether verbose detail should be echoed to the terminal. */
  verbose: boolean;
  /** Path to append log lines to, or null to log nothing to disk. */
  logFile: string | null;
  /** Sink for terminal output (defaults to process.stdout via caller). */
  out: NodeJS.WritableStream;
}

/** The logger a command handler consumes. */
export interface Logger {
  /** Terminal report line (non-sensitive). Never written to the log file. */
  report(msg: string): void;
  /** Terminal-only sensitive line (password / mnemonic). Never logged. */
  reportSecret(msg: string): void;
  /** Verbose detail: terminal (if --verbose) + log file. */
  info(msg: string): void;
  /** Warning: terminal (if --verbose) + log file. */
  warn(msg: string): void;
  /** Error: terminal + log file. */
  error(msg: string): void;
}

/** Build a {@link Logger} from global CLI flags. */
export function createLogger(opts: LoggerOptions): Logger {
  const { verbose, logFile, out } = opts;

  const writeOut = (line: string): void => {
    out.write(line + "\n");
  };

  // Best-effort: a log-file failure must never crash a run.
  const writeLog = (line: string): void => {
    if (!logFile) return;
    try {
      appendFileSync(logFile, line + "\n");
    } catch {
      // Ignore: logging is a non-critical side effect.
    }
  };

  return {
    report: (msg) => writeOut(msg),
    reportSecret: (msg) => writeOut(msg),
    info: (msg) => {
      if (verbose) writeOut(msg);
      writeLog(msg);
    },
    warn: (msg) => {
      if (verbose) writeOut(msg);
      writeLog(msg);
    },
    error: (msg) => {
      writeOut(msg);
      writeLog(msg);
    },
  };
}
