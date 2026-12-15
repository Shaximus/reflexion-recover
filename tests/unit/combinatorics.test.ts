import { describe, it, expect } from "vitest";
import {
  twoTokenCompounds,
  threeTokenCompounds,
} from "../../src/candidates/combinatorics.js";
import { makeProfile } from "./profile-factory.js";

// Cross-token leet: pre-leet each token individually (capped at 4 leet
// variants per token), then join. Whole-string leet applies every subset to
// ALL occurrences at once, so it can never produce e.g. "Veget@_Bulma"
// (only Vegeta's 'a' leeted, Bulma's shared 'a' left raw).

describe("twoTokenCompounds — cross-token leet second pass", () => {
  // Controlled map: only 'a' -> '@'. Vegeta -> 1 variant "Veget@",
  // Bulma -> 1 variant "Bulm@". Second pass skips the raw+raw pair only,
  // yielding 3 more per ordered pair: 2x2 (base) + 2x3 (cross) = 10 total.
  const gapProfile = () =>
    makeProfile({
      names: ["Vegeta", "Bulma"],
      delimiters: ["_"],
      leet_map: { a: "@" },
    });

  it("yields a compound where only the FIRST token is leeted", () => {
    // Whole-string leet of "Vegeta_Bulma" with a -> @ also hits Bulma's 'a'
    // ("Veget@_Bulm@"); only cross-token leet can leave Bulma raw.
    const out = [...twoTokenCompounds(gapProfile())];
    expect(out).toContain("Veget@_Bulma");
  });

  it("yields a compound where only the SECOND token is leeted", () => {
    const out = [...twoTokenCompounds(gapProfile())];
    expect(out).toContain("Bulma_Veget@");
  });

  it("yields a compound where BOTH tokens are leeted", () => {
    const out = [...twoTokenCompounds(gapProfile())];
    expect(out).toContain("Veget@_Bulm@");
  });

  it("skips the raw+raw pair: first-pass bases appear exactly once", () => {
    const out = [...twoTokenCompounds(gapProfile())];
    expect(out.filter((c) => c === "Vegeta_Bulma")).toHaveLength(1);
    expect(out.filter((c) => c === "Bulma_Vegeta")).toHaveLength(1);
    expect(out).toHaveLength(10); // 2 bases + 2 whole-string variants + 6 cross
  });

  // Default map: Vegeta has distinct leet chars {e,g,t,a} -> 15 variants,
  // capped at 4 kept: "V3g3ta" ({e}), "Ve9eta" ({g}), "V393ta" ({e,g}),
  // "Vege7a" ({t}). Dropped (mask >= 5) include "Veget@" ({a}) and "V393t@"
  // ({g,a}). Bulma -> {a} -> 1 variant "Bulm@".
  const capProfile = () =>
    makeProfile({ names: ["Vegeta", "Bulma"], delimiters: ["_"] });

  it("caps leet variants per token at 4 and bounds total expansion", () => {
    const out = [...twoTokenCompounds(capProfile())];
    // Dropped Vegeta variants must not appear in cross-token compounds.
    expect(out).not.toContain("Veget@_Bulma");
    expect(out).not.toContain("V393t@_Bulma");
    expect(out).not.toContain("V3g37@_Bulma");
    // Exact yield, deterministic:
    //   first pass: 2 ordered pairs x (1 base + 15 whole-string variants) = 32
    //   second pass: (Vegeta,Bulma): 5x2-1 = 9; (Bulma,Vegeta): 2x5-1 = 9
    // Without the per-token cap the second pass would yield 62 (total 94).
    expect(out).toHaveLength(50);
  });

  it("yields only raw joins when leet is disabled", () => {
    const p = makeProfile({
      names: ["Vegeta", "Bulma"],
      delimiters: ["_"],
      leet_speak: false,
    });
    expect([...twoTokenCompounds(p)]).toEqual([
      "Vegeta_Bulma",
      "Bulma_Vegeta",
    ]);
  });
});

describe("threeTokenCompounds — no cross-token leet", () => {
  it("output is unchanged: base + whole-string leet variants only", () => {
    // alpha: {a}; beta: {e,t,a}; gamma: {a,g}. Each ordered triple uses all
    // three tokens -> distinct leet chars {a,e,t,g} -> 15 whole-string
    // variants per base. 6 ordered triples x (1 base + 15 variants) = 96.
    // A cross-token pass would inflate this.
    const p = makeProfile({
      names: ["alpha", "beta", "gamma"],
      delimiters: ["_"],
    });
    const out = [...threeTokenCompounds(p)];
    expect(out).toHaveLength(96);
    // "@lph@_beta_gamma" pre-leets only the first token: whole-string leet
    // with a -> @ also hits beta's and gamma's 'a's, so only a cross-token
    // pass could produce this — and threeTokenCompounds must not run one.
    expect(out).not.toContain("@lph@_beta_gamma");
  });
});