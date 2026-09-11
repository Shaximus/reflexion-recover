// The full, categorized password-profile question bank (guide §5.2 / §5.5).
//
// Each question maps one or more interview answers onto a {@link PasswordProfile}
// field. The `name` of a question is the raw-answer key that
// {@link buildProfile} reads, so the interactive interview and a `--answers`
// JSON file produce the same shape.
//
// OFFLINE ONLY: this module is pure data + inquirer question descriptors — it
// performs NO network calls.

/** The interview categories, in priority order. */
export type QuestionCategory =
  | "personal"
  | "interests_fandoms"
  | "password_habits"
  | "temporal"
  | "technical"
  | "direct_guesses";

/** inquirer prompt type — the only three the interviewer needs. */
export type QuestionType = "input" | "confirm" | "list";

/** A single interview question and how it maps onto the profile. */
export interface Question {
  /** Category the question belongs to (drives interview ordering). */
  category: QuestionCategory;
  /** inquirer prompt type. */
  type: QuestionType;
  /** Raw-answer key this question writes (read by buildProfile). */
  name: string;
  /** Prompt message shown to the client. */
  message: string;
  /** For `list`: the selectable choices. */
  choices?: string[];
  /** Sensible default. */
  default?: unknown;
  /** Extra context shown under the message. */
  help?: string;
}

/** Human-readable category titles used as interview section headers. */
export const CATEGORY_TITLES: Record<QuestionCategory, string> = {
  personal: "Personal details",
  interests_fandoms: "Interests & fandoms",
  password_habits: "Password habits",
  temporal: "Timing",
  technical: "Technical recall",
  direct_guesses: "Direct guesses",
};

/** Order the interviewer walks categories in. */
export const CATEGORY_ORDER: QuestionCategory[] = [
  "personal",
  "interests_fandoms",
  "password_habits",
  "temporal",
  "technical",
  "direct_guesses",
];

// ---------------------------------------------------------------------------
// The bank
// ---------------------------------------------------------------------------

/**
 * The full question bank. Grouped by category; the interviewer flattens it in
 * {@link CATEGORY_ORDER}. Every `name` here is a raw-answer key that
 * {@link buildProfile} understands (see that file for the mapping).
 */
export const QUESTION_BANK: Question[] = [
  // --- personal ------------------------------------------------------------
  {
    category: "personal",
    type: "input",
    name: "clientAlias",
    message: "Client alias (NOT a real name — e.g. 'client-01'):",
    help: "An alias only. The client's real name is never stored (guide §8.4).",
    default: "client",
  },
  {
    category: "personal",
    type: "input",
    name: "names",
    message: "Names the password might use (self, family, partners, pets):",
    help: "Comma-separated. First names, nicknames, names of children/pets.",
  },
  {
    category: "personal",
    type: "input",
    name: "family_names",
    message: "Family / partner / relative names (comma-separated):",
  },
  {
    category: "personal",
    type: "input",
    name: "pet_names",
    message: "Pet names (comma-separated):",
  },

  // --- interests / fandoms ------------------------------------------------
  {
    category: "interests_fandoms",
    type: "input",
    name: "words",
    message: "Words, hobbies, sports, brands the password might contain:",
    help: "Comma-separated. Fandoms, teams, brands, favorite words.",
  },
  {
    category: "interests_fandoms",
    type: "input",
    name: "fandoms",
    message: "Fandoms / characters / shows / games (comma-separated):",
  },
  {
    category: "interests_fandoms",
    type: "input",
    name: "phrases",
    message: "Short phrases or mottos (comma-separated):",
    help: "e.g. 'go go go', 'never give up'.",
  },

  // --- password habits ----------------------------------------------------
  {
    category: "password_habits",
    type: "input",
    name: "known_passwords",
    message: "Passwords reused on other sites (comma-separated):",
    help: "Known other passwords — highest-value tokens; tried verbatim first.",
  },
  {
    category: "password_habits",
    type: "confirm",
    name: "leet_speak",
    message: "Leet speak likely (a->@, e->3, o->0, s->$, t->7, g->9)?",
    default: true,
  },
  {
    category: "password_habits",
    type: "list",
    name: "capitalization",
    message: "Capitalization style:",
    choices: ["unknown", "first", "all", "mixed", "lower"],
    default: "unknown",
    help: "first = First letter; all = ALL CAPS; mixed = alternating; lower = all lower.",
  },
  {
    category: "password_habits",
    type: "input",
    name: "delimiters",
    message: "Delimiters used between parts (comma-separated, e.g. _ - .):",
    default: "_",
  },
  {
    category: "password_habits",
    type: "input",
    name: "appended_numbers",
    message: "Numbers/years appended to the end (comma-separated):",
  },
  {
    category: "password_habits",
    type: "input",
    name: "prepended_numbers",
    message: "Numbers/years prepended to the front (comma-separated):",
  },

  // --- temporal -----------------------------------------------------------
  {
    category: "temporal",
    type: "input",
    name: "years",
    message: "Significant years (comma-separated, e.g. 2024 2019):",
    help: "These also feed appended/prepended numbers if not given above.",
  },
  {
    category: "temporal",
    type: "input",
    name: "estimated_creation_date",
    message: "When was the password likely created (YYYY-MM-DD)?",
    help: "Leave blank if unknown.",
  },

  // --- technical ----------------------------------------------------------
  {
    category: "technical",
    type: "input",
    name: "min_length",
    message: "Minimum length you remember (number of chars):",
  },
  {
    category: "technical",
    type: "input",
    name: "max_length",
    message: "Maximum length you remember (number of chars):",
  },
  {
    category: "technical",
    type: "input",
    name: "partial_recall",
    message: "Partial recall (e.g. 'starts with G', 'contains _', 'ends with 9'):",
  },
  {
    category: "technical",
    type: "input",
    name: "known_failed_attempts",
    message: "Passwords already tried and known to fail (comma-separated):",
    help: "These are excluded from candidates.",
  },

  // --- direct guesses ----------------------------------------------------
  {
    category: "direct_guesses",
    type: "input",
    name: "direct_guesses",
    message: "Best direct guesses, verbatim (comma-separated):",
    help: "Tried first, exactly as typed — highest priority.",
  },
  {
    category: "direct_guesses",
    type: "input",
    name: "best_guesses",
    message: "A few more specific guesses you can think of (comma-separated):",
  },
];

/** The questions grouped by category, in interview order. */
export function questionsByCategory(): Record<QuestionCategory, Question[]> {
  const out: Record<QuestionCategory, Question[]> = {
    personal: [],
    interests_fandoms: [],
    password_habits: [],
    temporal: [],
    technical: [],
    direct_guesses: [],
  };
  for (const q of QUESTION_BANK) out[q.category].push(q);
  return out;
}

/**
 * Flatten the bank into a single inquirer question list in interview order.
 * A `--answers` file may omit categories; the interviewer asks every question
 * in order and a client can leave any blank.
 */
export function buildQuestionList(): Question[] {
  const list: Question[] = [];
  for (const category of CATEGORY_ORDER) {
    for (const q of QUESTION_BANK) {
      if (q.category === category) list.push(q);
    }
  }
  return list;
}
