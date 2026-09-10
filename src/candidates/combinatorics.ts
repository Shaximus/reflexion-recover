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
