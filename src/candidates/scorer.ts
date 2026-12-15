// Probability-ordered candidate scoring (blueprint B4).
// Deterministic heuristic only — no model, no network. Pure function: the same
// input always produces the same score.
//
// OFFLINE ONLY: this module performs NO network calls.

import type { PasswordProfile } from "../types/profile.js";

/**
 * Heuristic score for a candidate password: higher score = try earlier.
 *
 * Scoring tiers (per blueprint B4):
 *   +1000 exact known password, +900 direct guess, +50 per contained name,
 *   +30 per contained word, +20 length ≤12, +10 length ≤8, +10 constant
 *   "survived the recall filter" bonus, −20 length >20.
 *
 * The +10 constant is identical for every candidate — it never changes the
 * relative order — but is kept per the brief so scores stay comparable.
 */
export function scoreCandidate(candidate: string, profile: PasswordProfile): number {
  let score = 0;

  // Exact known password → highest priority.
  if (profile.tokens.known_passwords.includes(candidate)) score += 1000;

  // Direct guess → very high.
  if (profile.direct_guesses.includes(candidate)) score += 900;

  // Contains a known name → medium.
  for (const name of profile.tokens.names) {
    if (candidate.toLowerCase().includes(name.toLowerCase())) score += 50;
  }

  // Contains a known word → medium.
  for (const word of profile.tokens.words) {
    if (candidate.toLowerCase().includes(word.toLowerCase())) score += 30;
  }

  // Shorter passwords are more common.
  if (candidate.length <= 12) score += 20;
  if (candidate.length <= 8) score += 10;

  // Survived the partial-recall filter → bonus (same for every candidate).
  score += 10;

  // Penalty for excessive length.
  if (candidate.length > 20) score -= 20;

  return score;
}