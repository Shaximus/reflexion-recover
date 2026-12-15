// Resolve secret material (mnemonic / partial phrase / passphrase) WITHOUT
// leaking it through argv. Generic over the flag family: callers pass
// name: "mnemonic" | "phrase" | "passphrase" and every message, label and
// derived flag (--<name>, --<name>-file, --<name>-stdin) follows. The
// passphrase family is OPTIONAL — callers that treat the secret as optional
// guard the zero-source case themselves and only call in when at least one
// source was supplied.
//
// OFFLINE ONLY. The three mutually exclusive input sources:
//   1. direct flag     (--mnemonic / --phrase)         — legacy; argv leaks via
//                                                       `ps aux` + shell history
//   2. file           (--mnemonic-file / --phrase-file) — recommended; docs advise
//                                                       chmod 600
//   3. stdin          (--mnemonic-stdin / --phrase-stdin) — pipe in, or type at a
//                                                       terminal and end with Ctrl-D
//
// SECURITY (guide §8.4): the resolved value is NEVER written to a log file or
// into error messages; errors name the offending flag only, never the content.
// File/stdin content is whitespace-trimmed (`echo` adds a trailing \n that
// would break validateMnemonic) and rejected when empty after trimming. The
// direct flag passes through byte-for-byte for exact backward compatibility.

import { readFileSync } from "node:fs";

export interface SecretInputChoice {
  /** Command name for the error prefix, e.g. "path-scan". */
  command: string;
  /** Option family name used to build flag labels: "mnemonic", "phrase" or "passphrase". */
  name: string;
  /** Direct-flag value (undefined when not supplied). */
  direct?: string;
  /** --<name>-file path (undefined when not supplied). */
  file?: string;
  /** --<name>-stdin flag (true when supplied). */
  stdin?: boolean;
  /** Stdin reader, injectable for tests (default: read fd 0). */
  readStdin?: () => string;
}

export type SecretInputResolution =
  | { ok: true; value: string }
  | { ok: false; error: string };

/** Resolve exactly one secret input source; never carries the secret in errors. */
export function resolveSecretInput(choice: SecretInputChoice): SecretInputResolution {
  const { command, name, direct, file, stdin } = choice;

  const sources: string[] = [];
  if (direct !== undefined) sources.push(`--${name}`);
  if (file !== undefined) sources.push(`--${name}-file`);
  if (stdin) sources.push(`--${name}-stdin`);

  if (sources.length === 0) {
    return {
      ok: false,
      error:
        `${command}: no ${name} provided — give exactly one of: ` +
        `--${name} "<...>" (argv leaks via ps aux + shell history), ` +
        `--${name}-file <path> (recommended; chmod 600), or ` +
        `--${name}-stdin (read from a pipe)`,
    };
  }
  if (sources.length > 1) {
    return {
      ok: false,
      error:
        `${command}: give exactly one ${name} source — got ${sources.length} ` +
        `(${sources.join(", ")}); pick one of --${name}, --${name}-file, --${name}-stdin`,
    };
  }

  // Direct flag: pass through byte-for-byte (exact backward compatibility).
  if (direct !== undefined) return { ok: true, value: direct };

  let raw: string;
  let label: string;
  if (file !== undefined) {
    label = `--${name}-file "${file}"`;
    try {
      raw = readFileSync(file, "utf8");
    } catch (err) {
      return {
        ok: false,
        error: `${command}: cannot read ${label} — ${(err as Error).message}`,
      };
    }
  } else {
    label = `--${name}-stdin`;
    const read = choice.readStdin ?? (() => readFileSync(0, "utf8"));
    try {
      raw = read();
    } catch (err) {
      return {
        ok: false,
        error: `${command}: cannot read ${label} — ${(err as Error).message}`,
      };
    }
  }

  // echo/pipes append a trailing newline; a trailing-\n phrase fails
  // validateMnemonic, so normalize before use.
  const value = raw.trim();
  if (value === "") {
    return {
      ok: false,
      error: `${command}: ${label} is empty after trimming — nothing to process`,
    };
  }
  return { ok: true, value };
}