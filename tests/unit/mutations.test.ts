import { describe, it, expect } from "vitest";
import type { MutationRule } from "../../src/types/candidate.js";
import { makeMutationRules, DEFAULT_LEET_MAP, DEFAULT_REPLACE_MAP, COMMON_SUFFIXES } from "../../src/candidates/mutations.js";
import { makeProfile } from "./profile-factory.js";

// A profile that exercises every rule with non-empty config.
const profile = makeProfile({
  delimiters: ["_", "-"],
  appended_numbers: ["26"],
  prepended_numbers: ["2024"],
  leet_speak: true,
  leet_map: {}, // empty -> effective default map
});

const rules = makeMutationRules(profile);

function rule(name: string): MutationRule {
  const r = rules.find((x) => x.name === name);
  if (r === undefined) throw new Error(`missing rule: ${name}`);
  return r;
}

describe("the 10 mutation rules", () => {
  it("1. LeetSpeak('Vegeta') includes the partial 'V3g3ta' and the full leet", () => {
    expect(profile.mutations.leet_map).toEqual({}); // default map is in effect
    const out = rule("leet_speak").apply("Vegeta");
    // partial leet (only 'e' -> '3') must be present
    expect(out).toContain("V3g3ta");
    // fully-leet 'Vegeta' = V e g e t a -> V 3 9 3 7 @
    expect(out).toContain("V3937@");
    // the original is never returned by the leet rule
    expect(out).not.toContain("Vegeta");
  });

  it("leet map is the configured default set", () => {
    expect(DEFAULT_LEET_MAP).toEqual({ a: "@", e: "3", i: "1", o: "0", s: "$", t: "7", g: "9" });
  });

  it("2. Capitalization produces first / all / none / alternating", () => {
    const out = rule("capitalization").apply("goku");
    expect(out).toContain("Goku"); // first
    expect(out).toContain("GOKU"); // all
    expect(out).toContain("goku"); // none
    expect(out).toContain("gOkU"); // alternating
  });

  it("3. NumberAppend appends profile numbers", () => {
    expect(rule("number_append").apply("Goku")).toEqual(["Goku26"]);
  });

  it("4. NumberPrepend prepends profile numbers", () => {
    expect(rule("number_prepend").apply("Goku")).toEqual(["2024Goku"]);
  });

  it("5. DelimiterJoin joins whitespace/hyphen parts with profile delimiters", () => {
    expect(rule("delimiter_join").apply("hello world")).toEqual(["hello_world", "hello-world"]);
    // a single-part token has nothing to join
    expect(rule("delimiter_join").apply("hello")).toEqual([]);
  });

  it("6. Reverse reverses the string", () => {
    expect(rule("reverse").apply("abc")).toEqual(["cba"]);
    // a palindrome has no reverse variant
    expect(rule("reverse").apply("aba")).toEqual([]);
  });

  it("7. DoubleChar doubles every character", () => {
    expect(rule("double_char").apply("pass")).toEqual(["ppaassss"]);
  });

  it("8. TruncateRight progressively drops trailing chars", () => {
    const out = rule("truncate_right").apply("Vegeta");
    expect(out).toEqual(["Veget", "Vege", "Veg", "Ve", "V"]);
  });

  it("9. CommonSuffix appends the common suffix set", () => {
    const out = rule("common_suffix").apply("Goku");
    expect(out).toEqual(["Goku!", "Goku!!", "Goku123", "Goku1234", "Goku420", "Goku26", "Goku2026"]);
    expect(COMMON_SUFFIXES).toContain("26");
  });

  it("10. CharReplace applies the configurable char-to-char map (default reverse-leet)", () => {
    expect(DEFAULT_REPLACE_MAP).toEqual({ "@": "a", "3": "e", "0": "o", "1": "i", "$": "s", "7": "t", "9": "g", "4": "a" });
    // "G0ku": 0 -> o
    expect(rule("char_replace").apply("G0ku")).toEqual(["Goku"]);
    // "V3g3ta": 3 -> e
    expect(rule("char_replace").apply("V3g3ta")).toEqual(["Vegeta"]);
    // no replaceable chars -> no variant
    expect(rule("char_replace").apply("Goku")).toEqual([]);
  });

  it("leet_speak=false yields no leet variants", () => {
    const off = makeProfile({ leet_speak: false, delimiters: ["_"], appended_numbers: ["26"] });
    const offRules = makeMutationRules(off);
    const leet = offRules.find((r) => r.name === "leet_speak");
    expect(leet !== undefined).toBe(true);
    expect(leet!.apply("Vegeta")).toEqual([]);
  });
});
