// Intake module: the interactive interview + profile construction (guide §5.2).
//
// OFFLINE ONLY. Re-exports the public surface of the intake module.

export { QUESTION_BANK, buildQuestionList, questionsByCategory } from "./questions.js";
export {
  CATEGORY_ORDER,
  CATEGORY_TITLES,
} from "./questions.js";
export type { Question, QuestionCategory, QuestionType } from "./questions.js";

export {
  runInterviewer,
  detectTty,
  loadAnswersFile,
} from "./interviewer.js";
export type { InterviewerConfig, PromptFn } from "./interviewer.js";

export { buildProfile } from "./profile-builder.js";
