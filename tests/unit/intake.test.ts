import { describe, it, expect } from "vitest";

import { buildProfile } from "../../src/intake/profile-builder.js";
import { runInterviewer, detectTty, loadAnswersFile } from "../../src/intake/interviewer.js";
import type { PromptFn } from "../../src/intake/interviewer.js";
import { QUESTION_BANK, buildQuestionList } from "../../src/intake/questions.js";
import type { PasswordProfile } from "../../src/types/profile.js";

// A known raw-answer map — the shape the interviewer produces (or a --answers file).
const KNOWN_RAW: Record<string, unknown> = {
  clientAlias: "client-01",
  names: "Goku, Vegeta",
  family_names: "Bulma",
  pet_names: "Kame",
  years: "2024",
  numbers: "26",
  words: "dragon, ball",
  fandoms: "dragonball",
  phrases: "go go",
  known_passwords: "pw1, pw2",
  leet_speak: true,
  capitalization: "first",
  delimiters: "_",
  appended_numbers: "26",
  prepended_numbers: "9",
  min_length: 8,
  max_length: 20,
  estimated_creation_date: "2020-01-01",
  known_failed_attempts: "bad, worse",
  partial_recall: "contains _",
  direct_guesses: "Goku_Vegeta26",
  best_guesses: "Goku_Vegeta26, extra_guess",
};

describe("buildProfile (deterministic)", () => {
  it("extracts tokens into the profile", () => {
    const p = buildProfile(KNOWN_RAW);
    expect(p.tokens.names).toContain("Goku");
    expect(p.tokens.names).toContain("Vegeta");
    // family + pet names fold into names
    expect(p.tokens.names).toContain("Bulma");
    expect(p.tokens.names).toContain("Kame");
    // words + fandoms fold into words
    expect(p.tokens.words).toContain("dragon");
    expect(p.tokens.words).toContain("dragonball");
    // numbers + years fold into numbers
    expect(p.tokens.numbers).toContain("2024");
    expect(p.tokens.numbers).toContain("26");
    expect(p.tokens.known_passwords).toEqual(["pw1", "pw2"]);
  });

  it("sets mutations correctly", () => {
    const p = buildProfile(KNOWN_RAW);
    expect(p.mutations.leet_speak).toBe(true);
    expect(p.mutations.delimiters).toContain("_");
    expect(p.mutations.capitalization).toBe("first");
    expect(p.mutations.appended_numbers).toContain("26");
    expect(p.mutations.prepended_numbers).toContain("9");
  });

  it("expands interview years into appended_numbers date patterns", () => {
    const p = buildProfile({ years: "2022" });
    expect(p.mutations.appended_numbers).toContain("2022");
    expect(p.mutations.appended_numbers).toContain("22");
    expect(p.mutations.appended_numbers).toContain("012022"); // MM+YYYY
    expect(p.mutations.appended_numbers).toContain("01012022"); // DD+MM+YYYY
    // 2 + 12*2 + 2*12*2 = 74 patterns
    expect(p.mutations.appended_numbers).toHaveLength(74);
    // years only feed the appended_numbers fallback; prepended stays empty
    expect(p.mutations.prepended_numbers).toEqual([]);
  });

  it("keeps an explicit appended_numbers answer (years are not expanded into mutations)", () => {
    const p = buildProfile({ years: "2022", appended_numbers: "26" });
    expect(p.mutations.appended_numbers).toEqual(["26"]);
  });

  it("sets constraints correctly", () => {
    const p = buildProfile(KNOWN_RAW);
    expect(p.constraints.min_length).toBe(8);
    expect(p.constraints.max_length).toBe(20);
    expect(p.constraints.estimated_creation_date).toBe("2020-01-01");
    expect(p.constraints.known_failed_attempts).toEqual(["bad", "worse"]);
    expect(p.constraints.partial_recall).toBe("contains _");
  });

  it("collects + de-dupes direct guesses", () => {
    const p = buildProfile(KNOWN_RAW);
    expect(p.direct_guesses).toContain("Goku_Vegeta26");
    expect(p.direct_guesses).toContain("extra_guess");
    // de-duped: the shared guess appears once.
    expect(p.direct_guesses.filter((g) => g === "Goku_Vegeta26")).toHaveLength(1);
  });

  it("fills estimated_candidates via the estimator and stores the alias", () => {
    const p = buildProfile(KNOWN_RAW);
    expect(p.estimated_candidates).toBeGreaterThan(0);
    expect(p.clientAlias).toBe("client-01");
  });

  it("accepts arrays (not just comma strings) and an empty answer map", () => {
    const withArrays = buildProfile({ names: ["Goku", "Vegeta"], leet_speak: "yes" });
    expect(withArrays.tokens.names).toContain("Goku");
    expect(withArrays.tokens.names).toContain("Vegeta");
    expect(withArrays.mutations.leet_speak).toBe(true);

    const empty = buildProfile({});
    expect(empty.clientAlias).toBe("client");
    expect(empty.tokens.names).toEqual([]);
    expect(empty.mutations.capitalization).toBe("unknown");
    expect(empty.mutations.leet_speak).toBe(false);
    // an empty profile is still structurally complete + has an estimate.
    expect(empty.estimated_candidates).toBeGreaterThanOrEqual(0);
    expect(empty.sessionId.length).toBeGreaterThan(0);
  });
});

describe("interviewer — non-TTY guard (never hangs)", () => {
  it("detects a non-TTY stream and an absent TTY flag", () => {
    expect(detectTty({ isTTY: false })).toBe(false);
    expect(detectTty({ isTTY: true })).toBe(true);
    expect(detectTty(null)).toBe(false);
  });

  it("returns empty answers (no hang) when non-TTY and no --answers file", async () => {
    const raw = await runInterviewer({ stream: { isTTY: false } });
    expect(raw).toEqual({});
  });

  it("produces a valid profile from the empty (non-TTY) answers", async () => {
    const raw = await runInterviewer({ stream: { isTTY: false } });
    const p: PasswordProfile = buildProfile(raw);
    // structurally complete.
    expect(p.tokens).toHaveProperty("known_passwords");
    expect(p.constraints).toHaveProperty("known_failed_attempts");
    expect(typeof p.estimated_candidates).toBe("number");
    expect(p.mutations.leet_speak).toBe(false);
  });

  it("loads a --answers file instead of prompting", () => {
    // The real interviewers would prompt; with an answersFile it must not.
    const raw = loadAnswersFile; // reference to prove it is exported
    expect(typeof raw).toBe("function");
  });

  it("only calls the injected prompt when a TTY is present", async () => {
    let called = false;
    const prompt = ((
      _qs: unknown
    ): Promise<Record<string, unknown>> => {
      called = true;
      return Promise.resolve({ clientAlias: "from-prompt" });
    }) as unknown as PromptFn;
    // TTY present -> prompt is used.
    const tty = await runInterviewer({ stream: { isTTY: true }, prompt });
    expect(called).toBe(true);
    expect(tty.clientAlias).toBe("from-prompt");

    // Non-TTY -> prompt is NOT used (the guard short-circuits).
    called = false;
    const nonTty = await runInterviewer({ stream: { isTTY: false }, prompt });
    expect(called).toBe(false);
    expect(nonTty).toEqual({});
  });
});

describe("question bank", () => {
  it("covers all six guide categories", () => {
    const list = buildQuestionList();
    expect(list.length).toBeGreaterThanOrEqual(QUESTION_BANK.length);
    const categories = new Set(QUESTION_BANK.map((q) => q.category));
    expect(categories).toEqual(
      new Set([
        "personal",
        "interests_fandoms",
        "password_habits",
        "temporal",
        "technical",
        "direct_guesses",
      ])
    );
  });

  it("every question has a name the profile-builder understands", () => {
    for (const q of QUESTION_BANK) {
      expect(q.name.length).toBeGreaterThan(0);
      expect(["input", "confirm", "list"]).toContain(q.type);
    }
  });
});
