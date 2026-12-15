// The candidate generator. MUST be an async generator — never materialize the
// full list in memory. Dedup + constraint filtering happen at the yield
// boundary so nothing illegal is ever yielded.
//
// OFFLINE ONLY: this module performs NO network calls.

import type { CandidateGenerator } from "../types/candidate.js";
import type { PasswordProfile } from "../types/profile.js";
import { extractTokenGroups, dedupe } from "./tokens.js";
import { makeMutationRules, compoundMutations, broaderCapitalization } from "./mutations.js";
import { twoTokenCompounds, threeTokenCompounds } from "./combinatorics.js";
import { scoreCandidate } from "./scorer.js";

// Keyboard-walk strings — standalone candidates from "broader mutations".
const KEYBOARD_WALKS = [
  "qwerty",
  "123456",
  "qwerty123",
  "1234567890",
  "qwertyuiop",
  "asdfghjkl",
  "zxcv",
];

// ---------------------------------------------------------------------------
// Constraint + dedup gate
// ---------------------------------------------------------------------------

function lengthOk(candidate: string, profile: PasswordProfile): boolean {
  const min = profile.constraints.min_length;
  const max = profile.constraints.max_length;
  if (min != null && candidate.length < min) return false;
  if (max != null && candidate.length > max) return false;
  return true;
}

/**
 * Interpret a partial_recall hint and decide if `candidate` is allowed.
 * Recognised patterns (case-insensitive):
 *   "starts with X"  -> candidate (lowercased) starts with X
 *   "ends with X"    -> candidate (lowercased) ends with X
 *   "contains X"     -> candidate contains X; "underscore"/"digit" are special
 * Unparseable hints do not filter (return true) so we never over-prune.
 */
function partialOk(candidate: string, partial: string | null): boolean {
  if (partial === null || partial.trim() === "") return true;
  const p = partial.trim().toLowerCase();
  const c = candidate.toLowerCase();

  if (p.startsWith("starts with ")) {
    const x = p.slice("starts with ".length).trim();
    return x.length === 0 ? true : c.startsWith(x);
  }
  if (p.startsWith("ends with ")) {
    const x = p.slice("ends with ".length).trim();
    return x.length === 0 ? true : c.endsWith(x);
  }
  if (p.startsWith("contains ")) {
    const x = p.slice("contains ".length).trim();
    if (x === "underscore") return candidate.includes("_");
    if (x === "digit") return /\d/.test(candidate);
    return x.length === 0 ? true : c.includes(x);
  }
  return true;
}

// ---------------------------------------------------------------------------
// Main generator
// ---------------------------------------------------------------------------

/** Candidates buffered before a scored, priority-ordered flush. See B4. */
export const SCORE_CHUNK_SIZE = 10_000;

/**
 * Score a buffered chunk and yield it in descending score order.
 * Ties keep pipeline order via an explicit index tiebreak (stable regardless
 * of the engine's sort implementation), preserving checkpoint/resume
 * determinism. Scores are computed once per candidate, not per comparison.
 */
function* yieldScored(chunk: string[], profile: PasswordProfile): Generator<string> {
  const scored = chunk.map((candidate, index) => ({
    candidate,
    index,
    score: scoreCandidate(candidate, profile),
  }));
  scored.sort((a, b) => b.score - a.score || a.index - b.index);
  for (const entry of scored) yield entry.candidate;
}

/**
 * Generate candidate passwords from a profile, highest-score first, lazily.
 *
 * Candidates are buffered in chunks of {@link SCORE_CHUNK_SIZE}, then scored
 * (deterministic heuristic, see scorer.ts) and yielded in descending score
 * order. The full list is never materialized: at most one chunk is buffered
 * at a time, and the underlying pipeline is pulled on demand only.
 *
 * Every yielded value is de-duplicated and passes the length / known-failed /
 * partial-recall constraints.
 */
export async function* generateCandidates(
  profile: PasswordProfile
): CandidateGenerator {
  let chunk: string[] = [];
  for await (const candidate of pipelineCandidates(profile)) {
    chunk.push(candidate);
    if (chunk.length >= SCORE_CHUNK_SIZE) {
      yield* yieldScored(chunk, profile);
      chunk = [];
    }
  }
  yield* yieldScored(chunk, profile);
}

/**
 * The raw generation pipeline (blueprint phases 1-6), yielding every candidate
 * that passes the dedup + constraint gate, in fixed pipeline order. Scored
 * reordering happens in {@link generateCandidates}, one chunk at a time.
 */
async function* pipelineCandidates(
  profile: PasswordProfile
): CandidateGenerator {
  const seen = new Set<string>();
  const failed = new Set(profile.constraints.known_failed_attempts);
  const groups = extractTokenGroups(profile);
  const building = dedupe([...groups.names, ...groups.numbers, ...groups.words, ...groups.phrases]);
  const rules = makeMutationRules(profile);
  const partial = profile.constraints.partial_recall;

  // The single gate every candidate passes through before being yielded.
  const accept = (candidate: string): boolean => {
    if (seen.has(candidate)) return false;
    if (failed.has(candidate)) return false;
    if (!lengthOk(candidate, profile)) return false;
    if (!partialOk(candidate, partial)) return false;
    seen.add(candidate);
    return true;
  };

  // Phase 1: direct guesses, verbatim, first.
  for (const g of profile.direct_guesses) {
    if (accept(g)) yield g;
  }

  // Phase 2: known passwords as-is, then with mutations.
  for (const pw of groups.knownPasswords) {
    if (accept(pw)) yield pw;
  }
  for (const pw of groups.knownPasswords) {
    for (const rule of rules) {
      for (const v of rule.apply(pw)) {
        if (accept(v)) yield v;
      }
    }
  }

  // Phase 3: single building tokens with all mutations.
  for (const t of building) {
    if (accept(t)) yield t;
    for (const rule of rules) {
      for (const v of rule.apply(t)) {
        if (accept(v)) yield v;
      }
    }
  }

  // Phase 4: two-token compounds (delimiter + leet), then number/suffix folds.
  for (const c of twoTokenCompounds(profile)) {
    if (accept(c)) yield c;
    for (const v of compoundMutations(c, profile)) {
      if (accept(v)) yield v;
    }
  }

  // Phase 5: three-token compounds (delimiter + leet), then number/suffix folds.
  for (const c of threeTokenCompounds(profile)) {
    if (accept(c)) yield c;
    for (const v of compoundMutations(c, profile)) {
      if (accept(v)) yield v;
    }
  }

  // Phase 6: broader mutations.
  // 6a. keyboard-walk standalone candidates.
  for (const k of KEYBOARD_WALKS) {
    if (accept(k)) yield k;
  }
  // 6b. camel / snake / UPPER_SNAKE + reversed on two-token compounds.
  for (const c of twoTokenCompounds(profile)) {
    for (const v of broaderCapitalization(c)) {
      if (accept(v)) yield v;
    }
    const r = Array.from(c)
      .reverse()
      .join("");
    if (accept(r)) yield r;
  }
}
