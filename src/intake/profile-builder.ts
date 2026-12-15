// buildProfile: convert raw interview answers into a PasswordProfile (guide §5.2).
//
// Pure + deterministic (no TTY, no inquirer, no network). The interviewer feeds
// a raw answer map here; the profile-builder normalizes it into tokens,
// mutations, constraints and direct guesses, then calls the estimator to fill
// `estimated_candidates`.
//
// SECURITY (guide §8.4): the tokens the owner recalls are the owner's OWN
// guesses, not a cracked password/mnemonic, so they are written to the profile
// by design. This module never produces or stores a recovered secret.

import { randomBytes } from "node:crypto";

import { fillEstimatedCandidates } from "../candidates/estimator.js";
import { expandYearPatterns } from "../candidates/mutations.js";
import type { PasswordProfile } from "../types/profile.js";

/** Capitalization styles the profile supports. */
type Capitalization = PasswordProfile["mutations"]["capitalization"];

// ---------------------------------------------------------------------------
// Coercion helpers — every raw answer arrives as an `unknown`
// ---------------------------------------------------------------------------

/** A raw answer as a trimmed string ("" for non-strings / null). */
function asString(value: unknown): string {
  return typeof value === "string" ? value : "";
}

/** A raw answer as a boolean. */
function asBoolean(value: unknown): boolean {
  if (typeof value === "boolean") return value;
  const s = asString(value).trim().toLowerCase();
  return s === "true" || s === "yes" || s === "y";
}

/**
 * Split a raw answer into a trimmed, de-duplicated list of non-empty strings.
 * Accepts a comma/semicolon-separated string OR an array of values.
 */
function asList(value: unknown): string[] {
  const seen = new Set<string>();
  const out: string[] = [];
  const push = (s: string): void => {
    const t = s.trim();
    if (t.length === 0 || seen.has(t)) return;
    seen.add(t);
    out.push(t);
  };

  if (Array.isArray(value)) {
    for (const v of value) {
      if (v == null) continue;
      const s = typeof v === "string" ? v : String(v);
      for (const part of s.split(/[;,\n]+/)) push(part);
    }
    return out;
  }
  if (typeof value === "string") {
    for (const part of value.split(/[;,\n]+/)) push(part);
  }
  return out;
}

/** A raw answer as a finite integer, or null. */
function asNumber(value: unknown): number | null {
  if (typeof value === "number" && Number.isFinite(value)) return Math.trunc(value);
  const s = asString(value).trim();
  if (s.length === 0) return null;
  const n = Number(s);
  return Number.isFinite(n) ? Math.trunc(n) : null;
}

/** A trimmed non-empty string, else null. */
function asNullableString(value: unknown): string | null {
  const s = asString(value).trim();
  return s.length > 0 ? s : null;
}

/** Validate a capitalization answer against the allowed set. */
function asCapitalization(value: unknown): Capitalization {
  const allowed: Capitalization[] = ["first", "all", "mixed", "lower", "unknown"];
  const s = asString(value).trim().toLowerCase() as Capitalization;
  return allowed.includes(s) ? s : "unknown";
}

/**
 * Parse an optional raw leet-map answer. Accepts a Record, or a string of
 * "src->dst" / "src=dst" pairs (comma/whitespace separated). Returns {} when
 * absent — the mutations engine then falls back to its DEFAULT_LEET_MAP.
 */
function asLeetMap(value: unknown): Record<string, string> {
  if (value && typeof value === "object" && !Array.isArray(value)) {
    const out: Record<string, string> = {};
    for (const [k, v] of Object.entries(value as Record<string, unknown>)) {
      const key = k.trim();
      const val = typeof v === "string" ? v.trim() : "";
      if (key.length > 0 && val.length > 0) out[key.toLowerCase()] = val;
    }
    return out;
  }
  const out: Record<string, string> = {};
  for (const pair of asString(value).split(/[;,\s]+/)) {
    const m = pair.match(/^([A-Za-z])\s*(?:->|=>|=)\s*(\S+)$/);
    if (m) out[m[1]!.toLowerCase()] = m[2]!;
  }
  return out;
}

// ---------------------------------------------------------------------------
// buildProfile
// ---------------------------------------------------------------------------

/**
 * Build a structurally-complete {@link PasswordProfile} from a raw answer map.
 * `now` is injected for deterministic tests. `estimated_candidates` is filled by
 * the estimator so the profile is ready to hand to the candidate generator.
 */
export function buildProfile(
  raw: Record<string, unknown>,
  now: string = new Date().toISOString()
): PasswordProfile {
  // --- tokens ---
  const names = asList(raw.names);
  for (const v of asList(raw.family_names)) names.push(v);
  for (const v of asList(raw.pet_names)) names.push(v);

  const years = asList(raw.years);
  const numbers = asList(raw.numbers);
  for (const v of years) numbers.push(v);

  const words = asList(raw.words);
  for (const v of asList(raw.fandoms)) words.push(v);

  const phrases = asList(raw.phrases);
  const known = asList(raw.known_passwords);

  // --- mutations ---
  const appended = asList(raw.appended_numbers);
  // Years fall back to appended_numbers as expanded date patterns (B1);
  // an explicit appended_numbers answer wins, unchanged.
  const effectiveAppended = appended.length > 0 ? appended : expandYearPatterns(years);
  const prepended = asList(raw.prepended_numbers);

  // --- constraints ---
  const created = asNullableString(raw.estimated_creation_date);

  const profile: PasswordProfile = {
    sessionId: asNullableString(raw.sessionId) ?? randomBytes(8).toString("hex"),
    createdAt: asString(raw.createdAt) || now,
    clientAlias: asString(raw.clientAlias) || "client",
    tokens: {
      names,
      numbers,
      words,
      phrases,
      known_passwords: known,
    },
    mutations: {
      leet_speak: asBoolean(raw.leet_speak),
      leet_map: asLeetMap(raw.leet_map),
      capitalization: asCapitalization(raw.capitalization),
      delimiters: asList(raw.delimiters),
      appended_numbers: effectiveAppended,
      prepended_numbers: prepended,
    },
    constraints: {
      min_length: asNumber(raw.min_length),
      max_length: asNumber(raw.max_length),
      estimated_creation_date: created,
      known_failed_attempts: asList(raw.known_failed_attempts),
      partial_recall: asNullableString(raw.partial_recall),
    },
    direct_guesses: [...asList(raw.direct_guesses), ...asList(raw.best_guesses)],
    estimated_candidates: 0,
  };

  // Direct guesses de-dup (best_guesses may repeat direct_guesses).
  profile.direct_guesses = dedupe(profile.direct_guesses);

  fillEstimatedCandidates(profile);
  return profile;
}

/** Preserve first-occurrence order, drop exact duplicates. */
function dedupe(values: string[]): string[] {
  const seen = new Set<string>();
  const out: string[] = [];
  for (const v of values) {
    if (v.length === 0 || seen.has(v)) continue;
    seen.add(v);
    out.push(v);
  }
  return out;
}
