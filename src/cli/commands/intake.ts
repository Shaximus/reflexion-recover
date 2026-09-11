// `recover intake --output <profile.json> [--answers <answers.json>]`
//
// OFFLINE ONLY. Runs the interactive interview (guide §5.2) and writes a valid
// {@link PasswordProfile} to disk — the input the candidate generator consumes.
//
// Non-TTY guard: a piped / automated run must never hang. When there is no TTY
// the interviewer either loads answers from `--answers <file>`, or produces an
// empty (but structurally valid) profile.
//
// SECURITY (guide §8.4): tokens the owner recalls are not secret material in the
// sense of a cracked password/mnemonic — they are the owner's own guesses — so
// they are written to the profile file by design. No password/mnemonic is ever
// produced here.

import { Command } from "commander";
import { green, red, gray } from "../colors.js";
import { writeFileSync } from "node:fs";

import { runInterviewer } from "../../intake/interviewer.js";
import { buildProfile } from "../../intake/profile-builder.js";
import { buildContextFromCommand } from "../context.js";

import type { CliContext } from "../context.js";
import type { PasswordProfile } from "../../types/profile.js";

export interface IntakeInput {
  output: string;
  /** Optional `--answers` JSON file (short-circuits the interview). */
  answersFile?: string | null;
  ctx: CliContext;
}

export interface IntakeResult {
  ok: boolean;
  output: string;
  /** The profile that was written (safe to inspect — holds owner recalls only). */
  profile: PasswordProfile;
  reportLines: string[];
  error?: string;
}

/** Run the intake command: interview -> buildProfile -> write JSON. */
export async function runIntake(input: IntakeInput): Promise<IntakeResult> {
  const { output, ctx, answersFile } = input;
  const { logger } = ctx;
  const lines: string[] = [];

  const emit = (line: string): void => {
    lines.push(line);
    logger.report(line);
  };

  // 1. Collect raw answers (interactive TTY, `--answers` file, or empty).
  const answers = await runInterviewer({ answersFile });

  // 2. Normalize into a complete PasswordProfile (estimator fills in).
  const profile = buildProfile(answers);

  // 3. Persist.
  try {
    writeFileSync(output, JSON.stringify(profile, null, 2));
  } catch (err) {
    const message = `intake: failed to write "${output}": ${(err as Error).message}`;
    logger.error(message);
    emit(red(message));
    return { ok: false, output, profile, reportLines: lines, error: message };
  }

  emit(green(`✓ wrote PasswordProfile to ${output}`));
  emit(gray(`  sessionId: ${profile.sessionId}`));
  emit(gray(`  clientAlias: ${profile.clientAlias}`));
  emit(gray(`  tokens: ${countTokens(profile)}`));
  emit(
    gray(
      `  mutations: leet=${profile.mutations.leet_speak} cap=${profile.mutations.capitalization} ` +
        `delims=${profile.mutations.delimiters.length} appended=${profile.mutations.appended_numbers.length}`
    )
  );
  emit(gray(`  constraints: min=${profile.constraints.min_length} max=${profile.constraints.max_length}`));
  emit(gray(`  direct_guesses: ${profile.direct_guesses.length}`));
  emit(gray(`  estimated candidates: ${profile.estimated_candidates}`));
  return { ok: true, output, profile, reportLines: lines };
}

function countTokens(profile: PasswordProfile): string {
  const t = profile.tokens;
  return `names=${t.names.length} numbers=${t.numbers.length} words=${t.words.length} ` +
    `phrases=${t.phrases.length} known=${t.known_passwords.length}`;
}

/** Register `recover intake --output <profile.json> [--answers <file>]`. */
export function registerIntake(program: Command): void {
  program
    .command("intake")
    .description("Run an interactive interview and write a PasswordProfile JSON")
    .requiredOption("--output <path>", "where to write the PasswordProfile")
    .option("--answers <path>", "load answers from a JSON file (non-interactive)")
    .action((opts: Record<string, unknown>, command: Command) => {
      const ctx = buildContextFromCommand(command);
      void runIntake({
        output: String(opts.output),
        answersFile: typeof opts.answers === "string" ? opts.answers : null,
        ctx,
      }).catch((err: Error) => {
        ctx.logger.error(`intake: ${err.message}`);
        process.exitCode = 1;
      });
    });
}
