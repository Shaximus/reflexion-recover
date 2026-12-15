// Compound generation: N-token compounds in order-matters fashion, with all
// delimiter + leet variants. Lazy generators — never materialize the full list.
//
// OFFLINE ONLY: this module performs NO network calls.

import type { PasswordProfile } from "../types/profile.js";
import { dedupe, extractBuildingTokens } from "./tokens.js";
import { effectiveDelimiters, effectiveLeetMap, leetVariants } from "./mutations.js";

/** Emit `base` (delimiter only) followed by every leet variant of `base`. */
function* emitCompound(
  base: string,
  leetOn: boolean,
  leetMap: Record<string, string>
): Generator<string> {
  yield base;
  if (leetOn) {
    for (const v of leetVariants(base, leetMap)) yield v;
  }
}

/**
 * Two-token compounds, order matters. For each ordered pair of distinct
 * building tokens and each delimiter, yield the joined form and its leet
 * variants. A base (delimiter-only) form precedes its leet variants so the
 * un-leet compound is tried first.
 *
 * After the whole-string pass, a second pass (only when leet is enabled)
 * pre-leets each token individually (capped at 4 leet variants per token)
 * and joins those, yielding compounds like `V3g3ta_Bulma` that whole-string
 * leet misses. The raw+raw pair is skipped as first-pass output.
 */
export function* twoTokenCompounds(profile: PasswordProfile): Generator<string> {
  const tokens = dedupe(extractBuildingTokens(profile));
  if (tokens.length < 2) return;

  const dels = effectiveDelimiters(profile);
  const leetMap = effectiveLeetMap(profile);
  const leetOn = profile.mutations.leet_speak;

  for (let i = 0; i < tokens.length; i++) {
    const a = tokens[i];
    if (a === undefined) continue;
    for (let j = 0; j < tokens.length; j++) {
      if (i === j) continue;
      const b = tokens[j];
      if (b === undefined) continue;
      for (const d of dels) {
        yield* emitCompound(a + d + b, leetOn, leetMap);
      }
    }
  }

  // Second pass: cross-token leet (pre-leet individual tokens, then join).
  if (leetOn) {
    for (let i = 0; i < tokens.length; i++) {
      const a = tokens[i];
      if (a === undefined) continue;
      const aVariants = [a, ...leetVariants(a, leetMap).slice(0, 4)]; // cap per-token leet
      for (let j = 0; j < tokens.length; j++) {
        if (i === j) continue;
        const b = tokens[j];
        if (b === undefined) continue;
        const bVariants = [b, ...leetVariants(b, leetMap).slice(0, 4)];
        for (const av of aVariants) {
          for (const bv of bVariants) {
            if (av === a && bv === b) continue; // skip: already yielded in first pass
            for (const d of dels) {
              yield av + d + bv;
            }
          }
        }
      }
    }
  }
}

/**
 * Three-token compounds, order matters. Same shape as twoTokenCompounds but
 * with an inner triple loop over distinct indices.
 */
export function* threeTokenCompounds(profile: PasswordProfile): Generator<string> {
  const tokens = dedupe(extractBuildingTokens(profile));
  if (tokens.length < 3) return;

  const dels = effectiveDelimiters(profile);
  const leetMap = effectiveLeetMap(profile);
  const leetOn = profile.mutations.leet_speak;

  for (let i = 0; i < tokens.length; i++) {
    const a = tokens[i];
    if (a === undefined) continue;
    for (let j = 0; j < tokens.length; j++) {
      if (i === j) continue;
      const b = tokens[j];
      if (b === undefined) continue;
      for (let k = 0; k < tokens.length; k++) {
        if (k === i || k === j) continue;
        const c = tokens[k];
        if (c === undefined) continue;
        for (const d of dels) {
          yield* emitCompound(a + d + b + d + c, leetOn, leetMap);
        }
      }
    }
  }
}
