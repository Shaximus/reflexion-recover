import { describe, it, expect } from "vitest";
import { scoreCandidate } from "../../src/candidates/scorer.js";
import { generateCandidates, SCORE_CHUNK_SIZE } from "../../src/candidates/generator.js";
import { makeProfile } from "./profile-factory.js";
import type { TestProfileInput } from "./profile-factory.js";

describe("scoreCandidate", () => {
  it("a known-password candidate outscores everything else", () => {
    const profile = makeProfile({
      known_passwords: ["Alpha9"],
      direct_guesses: ["Bravo8"],
      names: ["Charlie"],
      words: ["delta"],
    });
    const known = scoreCandidate("Alpha9", profile);
    const direct = scoreCandidate("Bravo8", profile);
    const nameHit = scoreCandidate("Charlie9", profile);
    const plain = scoreCandidate("zebra", profile);
    expect(known).toBeGreaterThan(direct);
    expect(direct).toBeGreaterThan(nameHit);
    expect(nameHit).toBeGreaterThan(plain);
  });

  it("exact known password and direct guess get the +1000 / +900 tiers", () => {
    const profile = makeProfile({
      known_passwords: ["Alpha9"],
      direct_guesses: ["Bravo8"],
    });
    // 1000 + 20 (len<=12) + 10 (len<=8) + 10 (constant)
    expect(scoreCandidate("Alpha9", profile)).toBe(1040);
    // 900 + 20 + 10 + 10
    expect(scoreCandidate("Bravo8", profile)).toBe(940);
  });

  it("names and words add containment bonuses, case-insensitively", () => {
    const profile = makeProfile({ names: ["Alpha"], words: ["beta"] });
    // 50 (name) + 20 + 10 + 10
    expect(scoreCandidate("AlphaX", profile)).toBe(90);
    // lowercased candidate still matches the token
    expect(scoreCandidate("alphax", profile)).toBe(90);
    // 30 (word) + 20 + 10 + 10
    expect(scoreCandidate("BetaX", profile)).toBe(70);
    // no containment: constant + length bonus only
    expect(scoreCandidate("qqqq", profile)).toBe(40);
  });

  it("applies length bonuses and penalties at the documented boundaries", () => {
    const profile = makeProfile();
    const len12 = "abcdefghijkl";
    const len13 = "abcdefghijklm";
    const len8 = "abcdefgh";
    const len20 = "a".repeat(20);
    const len21 = "a".repeat(21);
    // len 12: +20 bonus, no len<=8 bonus -> 30
    expect(scoreCandidate(len12, profile)).toBe(30);
    // len 13: no bonus -> constant only
    expect(scoreCandidate(len13, profile)).toBe(10);
    // len 8: +20 and +10 -> 40
    expect(scoreCandidate(len8, profile)).toBe(40);
    // len 20: no >20 penalty -> 10
    expect(scoreCandidate(len20, profile)).toBe(10);
    // len 21: -20 penalty -> -10
    expect(scoreCandidate(len21, profile)).toBe(-10);
  });

  it("is deterministic and returns plain numbers", () => {
    const profile = makeProfile({ names: ["Alpha"], words: ["beta"] });
    const a = scoreCandidate("AlphaBeta26", profile);
    const b = scoreCandidate("AlphaBeta26", profile);
    expect(a).toBe(b);
    expect(Number.isInteger(a)).toBe(true);
    expect(typeof a).toBe("number");
  });
});

describe("generateCandidates score ordering (B4)", () => {
  it("yields a known password before direct guesses despite pipeline phase order", async () => {
    // Pipeline phase 1 yields DG1 before phase 2 yields KP1; scoring must
    // reverse that (+1000 known password beats +900 direct guess).
    const profile = makeProfile({
      direct_guesses: ["DG1"],
      known_passwords: ["KP1"],
      names: ["zzz"],
    });
    const gen = generateCandidates(profile);
    const first = await gen.next();
    const second = await gen.next();
    expect(first.value).toBe("KP1");
    expect(second.value).toBe("DG1");
  });

  it("keeps pipeline order for equal scores (stable sort)", async () => {
    // D1 and D2 are both direct guesses of equal length: identical scores.
    // Stable ordering must preserve their pipeline order (D1 before D2).
    const profile = makeProfile({
      direct_guesses: ["D1", "D2"],
      names: ["qqq"],
    });
    const yields: string[] = [];
    for await (const c of generateCandidates(profile)) yields.push(c);
    const d1 = yields.indexOf("D1");
    const d2 = yields.indexOf("D2");
    expect(d1).toBeGreaterThanOrEqual(0);
    expect(d2).toBeGreaterThan(d1);
    // both outrank the lower-scored name candidate "qqq"
    expect(d1).toBeLessThan(yields.indexOf("qqq"));
    expect(d2).toBeLessThan(yields.indexOf("qqq"));
  });

  it("is chunk-lazy: pulling one candidate only pulls ~one chunk from the pipeline", async () => {
    const input: TestProfileInput = {
      names: ["alpha", "beta", "gamma", "delta", "epsilon", "zeta", "eta", "theta", "iota", "kappa", "lambda", "mu"],
      numbers: ["1", "42", "2026"],
      words: ["sun", "moon"],
      delimiters: ["_", "-", ".", ""],
      appended_numbers: ["26", "99"],
      prepended_numbers: ["2024"],
    };

    // Sanity: this profile produces well over one chunk of candidates, so the
    // probe below is meaningful.
    let total = 0;
    for await (const _ of generateCandidates(makeProfile(input))) {
      total++;
      if (total > SCORE_CHUNK_SIZE) break;
    }
    expect(total).toBeGreaterThan(SCORE_CHUNK_SIZE);

    // Probe: the gate inside the pipeline reads profile.constraints.min_length
    // once per candidate that passes the gate, giving a per-candidate step
    // counter for how much pipeline work a pull has driven.
    const profile = makeProfile(input);
    let gateReads = 0;
    Object.defineProperty(profile.constraints, "min_length", {
      get() {
        gateReads++;
        return null;
      },
      configurable: true,
    });

    const gen = generateCandidates(profile);
    const first = await gen.next();
    expect(first.done).toBe(false);
    const pipelineCandsPulled = gateReads; // one read per gated candidate
    expect(pipelineCandsPulled).toBeGreaterThan(0);
    expect(pipelineCandsPulled).toBeLessThanOrEqual(SCORE_CHUNK_SIZE);

    // The generator is still mid-pipeline: it did not run to completion to
    // produce its first value, and pulling further still works.
    const second = await gen.next();
    expect(second.done).toBe(false);
    expect(typeof second.value).toBe("string");
  });
});