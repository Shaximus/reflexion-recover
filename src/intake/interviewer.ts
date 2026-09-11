// Interactive intake interview engine (guide §5.2).
//
// Walks the categorized {@link QUESTION_BANK} and produces raw answers that
// {@link buildProfile} converts into a {@link PasswordProfile}.
//
// NON-TTY GUARD: a piped / automated (non-interactive) run must never hang
// waiting on a TTY. When there is no TTY the interviewer either loads answers
// from an `--answers <file>` JSON, or returns an empty answer map (which still
// yields a structurally-valid profile). It only ever calls inquirer when the
// stream is a real TTY.
//
// OFFLINE ONLY: no network calls.

import inquirer from "inquirer";
import { readFileSync } from "node:fs";

import { buildQuestionList } from "./questions.js";
import type { Question } from "./questions.js";

/** A prompt function compatible with inquirer v9's default export. */
export type PromptFn = <T extends Record<string, unknown> = Record<string, unknown>>(
  questions: Question[] | Question,
  answers?: Record<string, unknown>
) => Promise<T>;

/** Minimal structural type for an input stream we inspect for a TTY. */
interface StreamLike {
  isTTY?: boolean;
}

/** Configuration for a single interview run. */
export interface InterviewerConfig {
  /** If set, answers are loaded from this JSON file (no prompt at all). */
  answersFile?: string | null;
  /** The input stream to inspect for a TTY. Defaults to process.stdin. */
  stream?: StreamLike | null;
  /** Injectable prompt (defaults to inquirer.prompt). */
  prompt?: PromptFn;
}

/** True iff the given stream is an interactive TTY. */
export function detectTty(stream?: StreamLike | null): boolean {
  const s: StreamLike = stream ?? (process.stdin as unknown as StreamLike);
  const tty = s.isTTY;
  return typeof tty === "boolean" && tty === true;
}

/** Load raw answers from a JSON file. Returns {} on any read/parse failure. */
export function loadAnswersFile(path: string): Record<string, unknown> {
  try {
    const parsed = JSON.parse(readFileSync(path, "utf8")) as unknown;
    if (parsed && typeof parsed === "object" && !Array.isArray(parsed)) {
      return parsed as Record<string, unknown>;
    }
    return {};
  } catch {
    return {};
  }
}

/**
 * Run the interview and return the raw answer map.
 *
 * Priority:
 *   1. `answersFile` -> load it and return (never prompts).
 *   2. TTY present   -> prompt interactively (inquirer), fall back to {} if
 *      cancelled/errored.
 *   3. No TTY        -> return {} immediately (the non-TTY guard; never hangs).
 */
export async function runInterviewer(cfg: InterviewerConfig = {}): Promise<Record<string, unknown>> {
  if (cfg.answersFile) {
    return loadAnswersFile(cfg.answersFile);
  }

  if (!detectTty(cfg.stream)) {
    // Non-interactive: do NOT block waiting for a TTY.
    return {};
  }

  const prompt: PromptFn = cfg.prompt ?? (inquirer.prompt as unknown as PromptFn);
  try {
    const result = await prompt(buildQuestionList(), {});
    return result as Record<string, unknown>;
  } catch {
    // A cancelled/errored interview still yields a valid (empty) profile.
    return {};
  }
}
