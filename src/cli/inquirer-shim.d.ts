// Minimal ambient type declaration for `inquirer@9`.
//
// The installed inquirer package ships NO type declarations (no `types` field,
// no bundled `.d.ts`). This shim is the single place that gives the type
// checker a shape for the import so `npx tsc --noEmit` passes under strict mode.
// It mirrors the real inquirer v9 default export: an object whose `.prompt`
// function resolves to the answers object.
//
// OFFLINE ONLY. Used by the `intake` command for its interactive interview.

declare module "inquirer" {
  /** A single interview question. Only the fields the intake command uses are
   *  modelled; inquirer accepts far more, so `[key: string]: unknown` covers
   *  the rest without lying about the surface. */
  export interface Question {
    type: string;
    name: string;
    message: string;
    default?: unknown;
    choices?: Array<string | { name: string; value: unknown; disabled?: boolean }>;
    when?: (answers: Answers) => boolean;
    [key: string]: unknown;
  }

  /** The resolved answers for a prompt, keyed by each question's `name`. */
  export type Answers = Record<string, unknown>;

  /** A prompt function: given a question list (or a single question), resolve
   *  to the answers. Generics let a caller narrow the answer shape. */
  export interface Prompt {
    <T extends Answers = Answers>(
      questions: Question[] | Question,
      answers?: Answers
    ): Promise<T>;
  }

  interface Inquirer {
    prompt: Prompt;
    createPromptModule: (opt?: unknown) => Prompt;
    registerPrompt: (name: string, prompt: unknown) => void;
    restoreDefaultPrompts: () => void;
    Separator: unknown;
    ui: unknown;
  }

  const inquirer: Inquirer;
  export default inquirer;
}
