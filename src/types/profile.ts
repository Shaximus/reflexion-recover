// Password profile types — output of the intake interview, input to the candidate generator.
// Matches guide §5.2 exactly.

export interface PasswordProfile {
  sessionId: string;
  createdAt: string;
  /** Alias only. NEVER store the client's real name in the profile. */
  clientAlias: string;

  /** Raw tokens extracted from the interview. */
  tokens: {
    names: string[];
    numbers: string[];
    words: string[];
    phrases: string[];
    known_passwords: string[];
  };

  /** Mutation preferences derived from the interview. */
  mutations: {
    leet_speak: boolean;
    leet_map: Record<string, string>;
    capitalization: "first" | "all" | "mixed" | "lower" | "unknown";
    delimiters: string[];
    appended_numbers: string[];
    prepended_numbers: string[];
  };

  /** Hard constraints that filter/prune the search space. */
  constraints: {
    min_length: number | null;
    max_length: number | null;
    estimated_creation_date: string | null;
    /** Passwords already tried and known to fail — excluded from candidates. */
    known_failed_attempts: string[];
    /** Partial recall, e.g. "starts with G" or "contains underscore". */
    partial_recall: string | null;
  };

  /** Direct guesses — highest-priority candidates, tried first, verbatim. */
  direct_guesses: string[];

  /** Estimated candidate count, filled in by the estimator after profile is complete. */
  estimated_candidates: number;
}
