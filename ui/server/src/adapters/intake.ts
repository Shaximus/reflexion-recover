/// <reference path="../../../../src/cli/inquirer-shim.d.ts" />
import { mkdirSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import type { Writable } from "node:stream";
import { QUESTION_BANK, CATEGORY_ORDER, CATEGORY_TITLES, type Question } from "../../../../src/intake/questions.js";
import { runIntake } from "../../../../src/cli/commands/intake.js";
import { createQuietContext } from "../cli-context.js";
import type { UiConfig } from "../types.js";

export interface QuestionsPayload {
  categories: { id: string; title: string }[];
  questions: Question[];
}

export function questionsPayload(): QuestionsPayload {
  return {
    categories: CATEGORY_ORDER.map((id) => ({ id, title: CATEGORY_TITLES[id] })),
    questions: QUESTION_BANK,
  };
}

export interface BuildProfileInput {
  answers: Record<string, unknown>;
  name: string;
}

export async function buildProfileFile(cfg: UiConfig, input: BuildProfileInput): Promise<{
  ok: boolean; output: string; profile: unknown; reportLines: string[]; error?: string;
}> {
  const stamp = Date.now();
  const answersDir = join(cfg.sessionDir, "ui", "intake-answers");
  const profilesDir = join(cfg.sessionDir, "ui", "profiles");
  mkdirSync(answersDir, { recursive: true, mode: 0o700 });
  mkdirSync(profilesDir, { recursive: true, mode: 0o700 });
  const answersPath = join(answersDir, `answers-${stamp}.json`);
  writeFileSync(answersPath, JSON.stringify(input.answers, null, 2) + "\n", { mode: 0o600 });
  const outputPath = join(profilesDir, `${input.name}-${stamp}.json`);
  const { ctx } = createQuietContext(cfg.sessionDir);
  try {
    const result = await runIntake({ output: outputPath, answersFile: answersPath, ctx });
    return {
      ok: result.ok,
      output: result.output,
      profile: result.profile,
      reportLines: result.reportLines,
      ...(result.error !== undefined ? { error: result.error } : {}),
    };
  } finally {
    // ctx.out is always a node:stream Writable (createQuietContext's sink), but
    // CliContext types it as NodeJS.WritableStream, which lacks destroy().
    (ctx.out as unknown as Writable).destroy();
  }
}
