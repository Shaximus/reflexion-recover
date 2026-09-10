// Search-space estimation and ETA. Rough, bounded, offline.
// These are upper-bound approximations — the generator is the source of truth,
// but the estimator lets the profile report a sane candidate count up front.
//
// OFFLINE ONLY: this module performs NO network calls.

import type { PasswordProfile } from "../types/profile.js";
import { extractTokens } from "./tokens.js";

/** Hard cap so an estimate never overflows to Infinity / a NaN. */
const CAP = 1_000_000_000_000; // 1e12

/**
 * Rough upper-bound estimate of how many candidates the generator can produce
 * for a profile. Deliberately simple and capped; it is an ordering hint, not a
 * count that must be exact.
 */
export function estimateSearchSpace(profile: PasswordProfile): number {
  const building = extractTokens(profile).length;
  const known = profile.tokens.known_passwords.length;
  const direct = profile.direct_guesses.length;
  const delims = Math.max(1, profile.mutations.delimiters.length);
  const appended = profile.mutations.appended_numbers.length;
  const prepended = profile.mutations.prepended_numbers.length;
  const suffixes = 7;
  const leetFactor = profile.mutations.leet_speak ? 8 : 1;

  // Average number of mutation variants a single token produces.
  const perToken = 1 + 10 + leetFactor + appended + prepended + suffixes;

  let est = 0;
  est += direct; // phase 1
  est += known + known * perToken; // phase 2
  est += building * perToken; // phase 3
  // phase 4: two-token compounds, order matters, delimiter + leet, then folds.
  est += building * building * delims * leetFactor * (1 + appended + prepended + suffixes);
  // phase 5: three-token compounds.
  est += building * building * building * delims * leetFactor;
  // phase 6: keyboard walks + broader capitalization / reversed compounds.
  est += 12 + building * building * delims * 3;

  return Math.min(est, CAP);
}

/** ETA in seconds for a given candidate count and throughput (candidates/second). */
export function estimateEta(candidates: number, throughputPerSec: number): number {
  if (throughputPerSec <= 0) return 0;
  return candidates / throughputPerSec;
}

/** Fill `profile.estimated_candidates` in place. Returns the value for convenience. */
export function fillEstimatedCandidates(profile: PasswordProfile): number {
  const n = estimateSearchSpace(profile);
  profile.estimated_candidates = n;
  return n;
}
