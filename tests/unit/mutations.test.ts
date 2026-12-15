import { describe, it, expect } from "vitest";
import type { MutationRule } from "../../src/types/candidate.js";
import { makeMutationRules, DEFAULT_LEET_MAP, DEFAULT_REPLACE_MAP, COMMON_SUFFIXES, expandYearPatterns } from "../../src/candidates/mutations.js";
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

describe("the mutation rules", () => {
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

  it("keyboard_proximity sits between common_suffix and char_replace", () => {
    const names = rules.map((r) => r.name);
    expect(names.indexOf("keyboard_proximity")).toBe(names.indexOf("common_suffix") + 1);
    expect(names.indexOf("keyboard_proximity")).toBe(names.indexOf("char_replace") - 1);
  });
});

describe("keyboard_proximity", () => {
  it("substitutes one character with an adjacent key", () => {
    const out = rule("keyboard_proximity").apply("goku");
    expect(out).toContain("yoku"); // g -> y
    expect(out).toContain("giku"); // o -> i
    expect(out).toContain("goju"); // k -> j
    expect(out).toContain("goki"); // u -> i
    // one substitution per variant; the token length is preserved
    for (const v of out) {
      expect(v).toHaveLength(4);
      expect(v).not.toBe("goku");
    }
  });

  it("preserves case at uppercase positions", () => {
    const out = rule("keyboard_proximity").apply("Goku");
    expect(out).toContain("Yoku"); // G -> Y stays uppercase
    expect(out).toContain("Giku"); // lower o -> lower i
  });

  it("caps output at 64 variants", () => {
    // 20 positions x 4 adjacent keys ('w' row) = 80 uncapped; the cap stops at 64.
    const out = rule("keyboard_proximity").apply("w".repeat(20));
    expect(out).toHaveLength(64);
  });

  it("skips non-letter characters", () => {
    expect(rule("keyboard_proximity").apply("1234!@#")).toEqual([]);
    expect(rule("keyboard_proximity").apply("g1")).toHaveLength(6); // only 'g' has adjacency
  });
});

describe("expandYearPatterns", () => {
  it("expands a 4-digit year into the documented date patterns", () => {
    const out = expandYearPatterns(["2022"]);
    expect(out).toContain("2022");
    expect(out).toContain("22");
    expect(out).toContain("0122"); // MM+YY
    expect(out).toContain("1222"); // MM+YY (December)
    expect(out).toContain("012022"); // MM+YYYY
    expect(out).toContain("122022"); // MM+YYYY (December)
    expect(out).toContain("01012022"); // DD+MM+YYYY (dd=01, m=1)
    expect(out).toContain("151222"); // DD+MM+YY (dd=15, m=12)
    // 2 + 12*2 + 2*12*2 = 74; the patterns never collide
    expect(out).toHaveLength(74);
  });

  it("dedupes repeated years", () => {
    expect(expandYearPatterns(["2022", "2022"])).toHaveLength(74);
  });

  it("passes non-4-digit input through unchanged", () => {
    expect(expandYearPatterns(["22", "20222", "abcd", ""])).toEqual(["22", "20222", "abcd", ""]);
  });
});
