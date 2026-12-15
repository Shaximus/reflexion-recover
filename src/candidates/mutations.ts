// Mutation rules (guide §5.5). Each rule maps one token to zero or more
// candidate tokens. Rules are composable and applied in priority order.
//
// OFFLINE ONLY: this module performs NO network calls.

import type { MutationRule } from "../types/candidate.js";
import type { PasswordProfile } from "../types/profile.js";
import { dedupe } from "./tokens.js";

// ---------------------------------------------------------------------------
// Configurable maps / constants
// ---------------------------------------------------------------------------

/** Default leet map: the guide's canonical substitution set. */
export const DEFAULT_LEET_MAP: Record<string, string> = {
  a: "@",
  e: "3",
  i: "1",
  o: "0",
  s: "$",
  t: "7",
  g: "9",
};

/** Default reverse-leet map for CharReplace (configurable). */
export const DEFAULT_REPLACE_MAP: Record<string, string> = {
  "@": "a",
  "3": "e",
  "0": "o",
  "1": "i",
  "$": "s",
  "7": "t",
  "9": "g",
  "4": "a",
};

/** Common suffixes appended to a candidate (CommonSuffix rule). */
export const COMMON_SUFFIXES = ["!", "!!", "123", "1234", "420", "26", "2026"];

/** US QWERTY keyboard adjacency — the keys neighbouring each letter. */
const ADJACENT_KEYS: Record<string, string[]> = {
  q: ["w", "a"],
  w: ["q", "e", "a", "s"],
  e: ["w", "r", "s", "d"],
  r: ["e", "t", "d", "f"],
  t: ["r", "y", "f", "g"],
  y: ["t", "u", "g", "h"],
  u: ["y", "i", "h", "j"],
  i: ["u", "o", "j", "k"],
  o: ["i", "p", "k", "l"],
  p: ["o", "l"],
  a: ["q", "w", "s", "z"],
  s: ["a", "w", "e", "d", "z", "x"],
  d: ["s", "e", "r", "f", "x", "c"],
  f: ["d", "r", "t", "g", "c", "v"],
  g: ["f", "t", "y", "h", "v", "b"],
  h: ["g", "y", "u", "j", "b", "n"],
  j: ["h", "u", "i", "k", "n", "m"],
  k: ["j", "i", "o", "l", "m"],
  l: ["k", "o", "p"],
  z: ["a", "s", "x"],
  x: ["z", "s", "d", "c"],
  c: ["x", "d", "f", "v"],
  v: ["c", "f", "g", "b"],
  b: ["v", "g", "h", "n"],
  n: ["b", "h", "j", "m"],
  m: ["n", "j", "k"],
};

// ---------------------------------------------------------------------------
// Effective-config helpers
// ---------------------------------------------------------------------------

/** The leet map to use: profile's, or the default when the profile leaves it empty. */
export function effectiveLeetMap(profile: PasswordProfile): Record<string, string> {
  const m = profile.mutations.leet_map;
  return Object.keys(m).length > 0 ? m : DEFAULT_LEET_MAP;
}

/** The delimiters to use: profile's, or the empty string when left empty. */
export function effectiveDelimiters(profile: PasswordProfile): string[] {
  const d = profile.mutations.delimiters;
  return d.length > 0 ? dedupe(d) : [""];
}

// ---------------------------------------------------------------------------
// Core leet engine
// ---------------------------------------------------------------------------

/**
 * Produce leet variants of `token` by applying every non-empty subset of the
 * leet-mappable characters present in the token. This yields the fully-leet
 * form AND every partial conversion (e.g. "Vegeta" -> "V3g3ta", where only
 * 'e' -> '3'). This is what lets a single rule recover the real-world partial
 * leet a user actually typed.
 *
 * Bounded: at most 2^(distinct leet chars) - 1 variants, capped at 256.
 * The original token is never returned (callers yield it separately).
 */
export function leetVariants(token: string, map: Record<string, string>): string[] {
  const leetChars = new Set<string>();
  for (const ch of token) {
    const l = ch.toLowerCase();
    if (map[l] !== undefined) leetChars.add(l);
  }
  const chars = [...leetChars];
  const n = chars.length;
  if (n === 0) return [];

  const variants: string[] = [];
  // cap the number of subsets to keep memory bounded for pathological tokens
  const MAX = 256;
  for (let mask = 1; mask < (1 << n); mask++) {
    if (variants.length >= MAX) break;
    const sub: Record<string, string> = {};
    for (let i = 0; i < n; i++) {
      if ((mask & (1 << i)) === 0) continue;
      const c = chars[i];
      if (c === undefined) continue;
      const repl = map[c];
      if (repl === undefined) continue;
      sub[c] = repl;
    }
    let out = "";
    for (const ch of token) {
      const mapped = sub[ch.toLowerCase()];
      out += mapped !== undefined ? mapped : ch;
    }
    if (out !== token) variants.push(out);
  }
  return variants;
}

// ---------------------------------------------------------------------------
// Capitalization schemes
// ---------------------------------------------------------------------------

function splitParts(s: string): string[] {
  return s.split(/[_\s-]+/).filter((p) => p.length > 0);
}

function camelCase(s: string): string {
  const parts = splitParts(s);
  if (parts.length === 0) return s.toLowerCase();
  const first = parts[0] ?? "";
  const rest = parts
    .slice(1)
    .map((p) => p.charAt(0).toUpperCase() + p.slice(1).toLowerCase())
    .join("");
  return first.toLowerCase() + rest;
}

function snakeCase(s: string): string {
  return splitParts(s)
    .map((p) => p.toLowerCase())
    .join("_");
}

function upperSnake(s: string): string {
  return splitParts(s)
    .map((p) => p.toUpperCase())
    .join("_");
}

/** Broader capitalization schemes beyond the base Capitalization rule. */
export function broaderCapitalization(token: string): string[] {
  return dedupe([camelCase(token), snakeCase(token), upperSnake(token)]);
}

// ---------------------------------------------------------------------------
// The 11 mutation rules
// ---------------------------------------------------------------------------

/** Build the 11 mutation rules, closed over the profile's mutation preferences. */
export function makeMutationRules(profile: PasswordProfile): MutationRule[] {
  const leetMap = effectiveLeetMap(profile);
  const delimiters = effectiveDelimiters(profile);
  const appended = profile.mutations.appended_numbers;
  const prepended = profile.mutations.prepended_numbers;

  // 1. LeetSpeak — configurable char map (default: a@ e3 i1 o0 s$ t7 g9).
  //    Produces every non-empty subset of leet substitutions.
  const leetSpeak: MutationRule = {
    name: "leet_speak",
    apply: (token) => (profile.mutations.leet_speak ? leetVariants(token, leetMap) : []),
  };

  // 2. Capitalization — first, all, none, alternating.
  const capitalization: MutationRule = {
    name: "capitalization",
    apply: (token) => {
      if (token.length === 0) return [];
      const first = token.charAt(0).toUpperCase() + token.slice(1).toLowerCase();
      const all = token.toUpperCase();
      const none = token.toLowerCase();
      const alt = Array.from(token)
        .map((ch, i) => (i % 2 === 0 ? ch.toLowerCase() : ch.toUpperCase()))
        .join("");
      return dedupe([first, all, none, alt]);
    },
  };

  // 3. NumberAppend — append digits/years from the profile.
  const numberAppend: MutationRule = {
    name: "number_append",
    apply: (token) => appended.map((n) => token + n),
  };

  // 4. NumberPrepend — prepend digits/years from the profile.
  const numberPrepend: MutationRule = {
    name: "number_prepend",
    apply: (token) => prepended.map((n) => n + token),
  };

  // 5. DelimiterJoin — join a token's whitespace/hyphen parts with profile delimiters.
  //    A single-part token has nothing to join, so it contributes no variant
  //    (real multi-token joining happens in combinatorics.ts).
  const delimiterJoin: MutationRule = {
    name: "delimiter_join",
    apply: (token) => {
      const parts = token.split(/[\s-]+/).filter((p) => p.length > 0);
      if (parts.length < 2) return [];
      const out: string[] = [];
      for (const d of delimiters) out.push(parts.join(d));
      return out;
    },
  };

  // 6. Reverse — reverse the string.
  const reverse: MutationRule = {
    name: "reverse",
    apply: (token) => {
      const r = Array.from(token)
        .reverse()
        .join("");
      return r === token ? [] : [r];
    },
  };

  // 7. DoubleChar — "pass" -> "ppaassss".
  const doubleChar: MutationRule = {
    name: "double_char",
    apply: (token) => {
      const d = Array.from(token)
        .map((c) => c + c)
        .join("");
      return d === token ? [] : [d];
    },
  };

  // 8. TruncateRight — progressively drop trailing characters.
  const truncateRight: MutationRule = {
    name: "truncate_right",
    apply: (token) => {
      const out: string[] = [];
      for (let len = token.length - 1; len >= 1; len--) out.push(token.slice(0, len));
      return out;
    },
  };

  // 9. CommonSuffix — append "!", "!!", "123", "1234", "420", "26", "2026".
  const commonSuffix: MutationRule = {
    name: "common_suffix",
    apply: (token) => COMMON_SUFFIXES.map((s) => token + s),
  };

  // 10. KeyboardProximity — substitute one character with an adjacent key.
  //     Models a typo when the password was originally SET.
  const keyboardProximity: MutationRule = {
    name: "keyboard_proximity",
    apply: (token) => {
      const out: string[] = [];
      const lower = token.toLowerCase();
      for (let i = 0; i < lower.length && out.length < 64; i++) {
        const ch = lower[i];
        const adj = ADJACENT_KEYS[ch ?? ""];
        if (!adj) continue;
        for (const replacement of adj) {
          const variant = token.slice(0, i) +
            (token[i] === token[i]?.toUpperCase() ? replacement.toUpperCase() : replacement) +
            token.slice(i + 1);
          out.push(variant);
        }
      }
      return out;
    },
  };

  // 11. CharReplace — configurable char-to-char replacement (default: reverse-leet).
  const charReplace: MutationRule = {
    name: "char_replace",
    apply: (token) => {
      let out = "";
      for (const ch of token) {
        const repl = DEFAULT_REPLACE_MAP[ch];
        out += repl !== undefined ? repl : ch;
      }
      return out === token ? [] : [out];
    },
  };

  return [
    leetSpeak,
    capitalization,
    numberAppend,
    numberPrepend,
    delimiterJoin,
    reverse,
    doubleChar,
    truncateRight,
    commonSuffix,
    keyboardProximity,
    charReplace,
  ];
}

/**
 * Number/suffix mutations to fold onto a compound base string (used by the
 * generator after combinatorics produces the delimiter+leet forms). Centralised
 * here so the compound pipeline stays DRY.
 */
export function compoundMutations(base: string, profile: PasswordProfile): string[] {
  const out: string[] = [];
  for (const n of profile.mutations.appended_numbers) out.push(base + n);
  for (const n of profile.mutations.prepended_numbers) out.push(n + base);
  for (const s of COMMON_SUFFIXES) out.push(base + s);
  return out;
}

/**
 * Expand a set of year strings into common date-format patterns. A valid
 * 4-digit year "2022" yields: the year and 2-char "22"; MM+YYYY and MM+YY
 * for all 12 months; DD+MM+YYYY and DD+MM+YY for DD ∈ {"01", "15"}.
 * Non-4-digit input passes through unchanged.
 */
export function expandYearPatterns(years: string[]): string[] {
  const out: string[] = [];
  for (const year of years) {
    if (!/^\d{4}$/.test(year)) {
      out.push(year);
      continue;
    }
    const y = year; // "2022"
    const yy = year.slice(2); // "22"
    out.push(y, yy);

    // MM + YYYY and MM + YY
    for (let m = 1; m <= 12; m++) {
      const mm = String(m).padStart(2, "0");
      out.push(mm + y); // "012022"
      out.push(mm + yy); // "0122"
    }

    // DD + MM + YYYY (just the 1st and 15th — don't explode the space)
    for (const dd of ["01", "15"]) {
      for (let m = 1; m <= 12; m++) {
        const mm = String(m).padStart(2, "0");
        out.push(dd + mm + y); // "01012022"
        out.push(dd + mm + yy); // "010122"
      }
    }
  }
  return dedupe(out);
}
