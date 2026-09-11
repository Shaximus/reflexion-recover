// `recover intake --output <profile.json>`
//
// OFFLINE ONLY. A basic interactive interview (via inquirer) that collects
// recall from the wallet owner and writes a valid {@link PasswordProfile} to
// disk — the input the candidate generator consumes. The question bank here is
// intentionally minimal (guide Phase 2 fleshes it out); the command's contract
// is that it always emits a structurally valid PasswordProfile.
//
// SECURITY (guide §8.4): tokens the owner recalls are not secret material in
// the sense of a cracked password/mnemonic — they are the owner's own guesses —
// so they are written to the profile file by design. No password/mnemonic is
// ever produced here.

import { Command } from "commander";
import { green, red, gray } from "../colors.js";
import { randomBytes } from "node:crypto";
import inquirer from "inquirer";

import { fillEstimatedCandidates } from "../../candidates/estimator.js";
import { buildContextFromCommand } from "../context.js";

import type { CliContext } from "../context.js";
import type { PasswordProfile } from "../../types/profile.js";

export interface IntakeInput {
  output: string;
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

/** Read a string out of an inquirer answer (coerces non-strings to ""). */
function asString(value: unknown): string {
  return typeof value === "string" ? value : "";
}

/** Split a comma-separated answer into a trimmed, de-duplicated list. */
function splitList(value: unknown): string[] {
  const seen = new Set<string>();
  const out: string[] = [];
  for (const raw of asString(value).split(",")) {
    const s = raw.trim();
    if (s.length === 0 || seen.has(s)) continue;
    seen.add(s);
    out.push(s);
  }
  return out;
}

/**
 * Build a structurally-valid PasswordProfile from interview answers.
 * `estimated_candidates` is filled by the estimator so the profile is complete.
 */
export function buildProfile(
  answers: Record<string, unknown>,
  now = new Date().toISOString()
): PasswordProfile {
  const capitalization =
    (asString(answers.capitalization) as PasswordProfile["mutations"]["capitalization"]) ||
    "unknown";
  const cap = ["first", "all", "mixed", "lower", "unknown"].includes(capitalization)
    ? (capitalization as PasswordProfile["mutations"]["capitalization"])
    : "unknown";

  const profile: PasswordProfile = {
    sessionId: randomBytes(8).toString("hex"),
    createdAt: now,
    clientAlias: asString(answers.clientAlias) || "client",
    tokens: {
      names: splitList(answers.names),
      numbers: splitList(answers.numbers),
      words: splitList(answers.words),
      phrases: splitList(answers.phrases),
      known_passwords: splitList(answers.known_passwords),
    },
    mutations: {
      leet_speak: answers.leet_speak === true,
      leet_map: {},
      capitalization: cap,
      delimiters: splitList(answers.delimiters),
      appended_numbers: [],
      prepended_numbers: [],
    },
    constraints: {
      min_length: null,
      max_length: null,
      estimated_creation_date: null,
      known_failed_attempts: splitList(answers.known_failed_attempts),
      partial_recall: null,
    },
    direct_guesses: splitList(answers.direct_guesses),
    estimated_candidates: 0,
  };

  fillEstimatedCandidates(profile);
  return profile;
}

/** The (minimal) question bank. Phase 2 expands this. */
function interviewQuestions() {
  return [
    { type: "input" as const, name: "clientAlias", message: "Client alias (not a real name):" },
    {
      type: "input" as const,
      name: "names",
      message: "Names the password might use (comma-separated):",
    },
    {
      type: "input" as const,
      name: "numbers",
      message: "Numbers / years (comma-separated):",
    },
    {
      type: "input" as const,
      name: "words",
      message: "Words or words-to-leet (comma-separated):",
    },
    {
      type: "input" as const,
      name: "known_passwords",
      message: "Any passwords you reuse elsewhere (comma-separated):",
    },
    {
      type: "input" as const,
      name: "direct_guesses",
      message: "Best direct guesses, verbatim (comma-separated):",
    },
    {
      type: "list" as const,
      name: "capitalization",
      message: "Capitalization style:",
      choices: ["unknown", "first", "all", "mixed", "lower"],
      default: "unknown",
    },
    {
      type: "input" as const,
      name: "delimiters",
      message: "Delimiters used (comma-separated, e.g. _ - .):",
    },
    {
      type: "confirm" as const,
      name: "leet_speak",
      message: "Leet speak likely (e.g. a->4, s->$)?",
      default: true,
    },
  ];
}

/**
 * Run the intake command: prompt the interview, build a PasswordProfile, and
 * write it to `output`. Returns the profile so callers (and tests) can assert.
 */
export async function runIntake(input: IntakeInput): Promise<IntakeResult> {
  const { output, ctx } = input;
  const { logger } = ctx;
  const lines: string[] = [];

  const emit = (line: string): void => {
    lines.push(line);
    logger.report(line);
  };

  let answers: Record<string, unknown>;
  if (process.stdin.isTTY) {
    // Interactive TTY: run the interview.
    try {
      const result = await inquirer.prompt(interviewQuestions());
      answers = result as Record<string, unknown>;
    } catch (err) {
      // A cancelled interview still yields a valid (empty) profile so downstream
      // tooling has something to consume.
      logger.warn(`intake: interview cancelled (${(err as Error).message}) — writing an empty profile`);
      answers = {};
    }
  } else {
    // Non-interactive (piped / automated): inquirer would block waiting for a
    // TTY, so skip it and write an empty profile. The full question bank is a
    // Phase 2 addition; the contract is that intake always emits a valid profile.
    logger.warn("intake: non-interactive input — writing an empty profile (pass --output for a template)");
    answers = {};
  }

  const profile = buildProfile(answers);

  try {
    const { writeFileSync } = await import("node:fs");
    writeFileSync(output, JSON.stringify(profile, null, 2));
  } catch (err) {
    const message = `intake: failed to write "${output}": ${(err as Error).message}`;
    logger.error(message);
    emit(red(message));
    return { ok: false, output, profile, reportLines: lines, error: message };
  }

  emit(green(`✓ wrote PasswordProfile to ${output}`));
  emit(gray(`  sessionId: ${profile.sessionId}`));
  emit(gray(`  tokens: ${countTokens(profile)}`));
  emit(gray(`  estimated candidates: ${profile.estimated_candidates}`));
  return { ok: true, output, profile, reportLines: lines };
}

function countTokens(profile: PasswordProfile): string {
  const t = profile.tokens;
  return `names=${t.names.length} numbers=${t.numbers.length} words=${t.words.length} ` +
    `phrases=${t.phrases.length} known=${t.known_passwords.length}`;
}

/** Register `recover intake --output <profile.json>`. */
export function registerIntake(program: Command): void {
  program
    .command("intake")
    .description("Run an interactive interview and write a PasswordProfile JSON")
    .requiredOption("--output <path>", "where to write the PasswordProfile")
    .action((opts: Record<string, unknown>, command: Command) => {
      const ctx = buildContextFromCommand(command);
      void runIntake({
        output: String(opts.output),
        ctx,
      }).catch((err: Error) => {
        ctx.logger.error(`intake: ${err.message}`);
        process.exitCode = 1;
      });
    });
}
