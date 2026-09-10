// Test-only helper: build a PasswordProfile from flat, partial fields.
// Keeps the unit tests readable and avoids repeating the full shape.

import type { PasswordProfile } from "../../src/types/profile.js";

export interface TestProfileInput {
  names?: string[];
  numbers?: string[];
  words?: string[];
  phrases?: string[];
  known_passwords?: string[];
  direct_guesses?: string[];
  leet_speak?: boolean;
  leet_map?: Record<string, string>;
  capitalization?: PasswordProfile["mutations"]["capitalization"];
  delimiters?: string[];
  appended_numbers?: string[];
  prepended_numbers?: string[];
  min_length?: number | null;
  max_length?: number | null;
  known_failed_attempts?: string[];
  partial_recall?: string | null;
}

export function makeProfile(p: TestProfileInput = {}): PasswordProfile {
  return {
    sessionId: "test-candidates",
    createdAt: "2026-09-10T00:00:00Z",
    clientAlias: "tester",
    tokens: {
      names: p.names ?? [],
      numbers: p.numbers ?? [],
      words: p.words ?? [],
      phrases: p.phrases ?? [],
      known_passwords: p.known_passwords ?? [],
    },
    mutations: {
      leet_speak: p.leet_speak ?? true,
      leet_map: p.leet_map ?? {},
      capitalization: p.capitalization ?? "unknown",
      delimiters: p.delimiters ?? [],
      appended_numbers: p.appended_numbers ?? [],
      prepended_numbers: p.prepended_numbers ?? [],
    },
    constraints: {
      min_length: p.min_length ?? null,
      max_length: p.max_length ?? null,
      estimated_creation_date: null,
      known_failed_attempts: p.known_failed_attempts ?? [],
      partial_recall: p.partial_recall ?? null,
    },
    direct_guesses: p.direct_guesses ?? [],
    estimated_candidates: 0,
  };
}
