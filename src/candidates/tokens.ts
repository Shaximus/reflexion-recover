// Raw token extraction from a PasswordProfile.
// Pure functions — no side effects, no network (guide §8.3).
//
// OFFLINE ONLY: this module performs NO network calls.

import type { PasswordProfile } from "../types/profile.js";

/** Grouped raw tokens, each category de-duplicated (first occurrence wins). */
export interface TokenGroups {
  names: string[];
  numbers: string[];
  words: string[];
  phrases: string[];
  knownPasswords: string[];
}

/** Preserve first-occurrence order, drop exact duplicates. */
export function dedupe(values: string[]): string[] {
  const seen = new Set<string>();
  const out: string[] = [];
  for (const v of values) {
    if (seen.has(v)) continue;
    seen.add(v);
    out.push(v);
  }
  return out;
}

/** Extract the raw tokens from a profile, grouped by category. */
export function extractTokenGroups(profile: PasswordProfile): TokenGroups {
  return {
    names: dedupe(profile.tokens.names),
    numbers: dedupe(profile.tokens.numbers),
    words: dedupe(profile.tokens.words),
    phrases: dedupe(profile.tokens.phrases),
    knownPasswords: dedupe(profile.tokens.known_passwords),
  };
}

/**
 * Flat, de-duplicated list of every raw token (names, numbers, words, phrases,
 * known_passwords) in category order. This is the token universe used by the
 * estimator and by compound generation.
 */
export function extractTokens(profile: PasswordProfile): string[] {
  const g = extractTokenGroups(profile);
  return dedupe([...g.names, ...g.numbers, ...g.words, ...g.phrases, ...g.knownPasswords]);
}

/**
 * Building tokens — everything except the known passwords. Known passwords are
 * full candidate passwords (handled verbatim in phase 2), not atomic building
 * blocks for compounds, so they are excluded here.
 */
export function extractBuildingTokens(profile: PasswordProfile): string[] {
  const g = extractTokenGroups(profile);
  return dedupe([...g.names, ...g.numbers, ...g.words, ...g.phrases]);
}
