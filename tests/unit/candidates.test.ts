import { describe, it, expect } from "vitest";
import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { join } from "node:path";
import { generateCandidates } from "../../src/candidates/generator.js";
import { estimateSearchSpace, estimateEta, fillEstimatedCandidates } from "../../src/candidates/estimator.js";
import type { PasswordProfile } from "../../src/types/profile.js";
import { makeProfile } from "./profile-factory.js";

const here = fileURLToPath(import.meta.url);
const FIXTURE = join(here, "..", "..", "fixtures", "candidates", "test-profile.json");

function loadFixture(): PasswordProfile {
  return JSON.parse(readFileSync(FIXTURE, "utf8")) as PasswordProfile;
}

describe("generateCandidates pipeline", () => {
  it("yields a guaranteed target within the first 2000 candidates", async () => {
    const profile = loadFixture();
    // fixture: names=["Goku","Vegeta"], delimiters=["_"], appended=["26"]
    // => two-token compound "Goku_Vegeta" + appended "26" = "Goku_Vegeta26"
    const target = "Goku_Vegeta26";
    let foundAt = -1;
    let n = 0;
    for await (const c of generateCandidates(profile)) {
      if (c === target) {
        foundAt = n;
        break;
      }
      n++;
    }
    expect(foundAt).toBeGreaterThanOrEqual(0);
    expect(foundAt).toBeLessThan(2000);
  });

  it("never yields a duplicate", async () => {
    const profile = makeProfile({
      names: ["alpha", "beta", "gamma"],
      numbers: ["1", "2", "26", "2026"],
      words: ["x", "y", "z"],
      delimiters: ["", "_", "-", "."],
      appended_numbers: ["26", "2026"],
      prepended_numbers: ["2024"],
    });
    const set = new Set<string>();
    let count = 0;
    for await (const c of generateCandidates(profile)) {
      set.add(c);
      count++;
      if (count >= 5000) break;
    }
    expect(set.size).toBe(count); // no duplicates among the first 5000
    expect(count).toBe(5000); // the rich profile produces well over 5000
  });

  it("yields direct_guesses before other phases", async () => {
    const profile = makeProfile({
      direct_guesses: ["DIRECT_FIRST"],
      names: ["zzz"],
    });
    const gen = generateCandidates(profile);
    const first = await gen.next();
    expect(first.done).toBe(false);
    expect(first.value).toBe("DIRECT_FIRST");
  });

  it("never yields a known_failed_attempt", async () => {
    const profile = makeProfile({
      direct_guesses: ["BAD", "GOOD"],
      names: ["BAD"],
      known_failed_attempts: ["BAD"],
    });
    let sawBad = false;
    let sawGood = false;
    let consumed = 0;
    for await (const c of generateCandidates(profile)) {
      if (c === "BAD") sawBad = true;
      if (c === "GOOD") sawGood = true;
      consumed++;
      if (consumed >= 200) break;
    }
    expect(sawBad).toBe(false);
    expect(sawGood).toBe(true);
  });

  it("respects the min_length constraint", async () => {
    const profile = makeProfile({
      min_length: 8,
      direct_guesses: ["short"], // 5 chars -> filtered
      names: ["aaaaaaaaa"], // 9 chars -> passes
    });
    let anyShort = false;
    let gotLong = false;
    let consumed = 0;
    for await (const c of generateCandidates(profile)) {
      if (c.length < 8) anyShort = true;
      if (c === "aaaaaaaaa") gotLong = true;
      consumed++;
      if (consumed >= 300) break;
    }
    expect(anyShort).toBe(false);
    expect(gotLong).toBe(true);
  });

  it("respects the max_length constraint", async () => {
    const profile = makeProfile({
      max_length: 6,
      names: ["ab"],
      appended_numbers: ["123456"], // "ab123456" = 8 chars -> filtered
    });
    let anyLong = false;
    let consumed = 0;
    for await (const c of generateCandidates(profile)) {
      if (c.length > 6) anyLong = true;
      consumed++;
      if (consumed >= 300) break;
    }
    expect(anyLong).toBe(false);
  });

  it("is lazy: consumes only 10 candidates without materializing the rest", async () => {
    const profile = makeProfile({
      names: ["one", "two", "three", "four", "five"],
      delimiters: ["_", "-", "."],
      appended_numbers: ["26", "2026", "420"],
    });
    const gen = generateCandidates(profile);
    let count = 0;
    while (true) {
      const r = await gen.next();
      if (r.done) break;
      count++;
      if (count >= 10) break;
    }
    expect(count).toBe(10);
  });

  it("honors a partial_recall 'contains underscore' hint", async () => {
    const profile = makeProfile({
      names: ["abc", "def"],
      delimiters: ["_", "-"],
      partial_recall: "contains underscore",
    });
    let sawUnderscore = true;
    let sawHyphen = false;
    let consumed = 0;
    for await (const c of generateCandidates(profile)) {
      if (!c.includes("_")) sawUnderscore = false;
      if (c.includes("-") && !c.includes("_")) sawHyphen = true;
      consumed++;
      if (consumed >= 400) break;
    }
    // every yielded candidate must contain an underscore
    expect(sawUnderscore).toBe(true);
    // and no underscore-free (hyphen) compound must slip through
    expect(sawHyphen).toBe(false);
  });
});

describe("estimator", () => {
  it("produces a finite, positive search-space estimate", () => {
    const profile = makeProfile({
      names: ["a", "b", "c"],
      numbers: ["26"],
      delimiters: ["_"],
      appended_numbers: ["26"],
    });
    const est = estimateSearchSpace(profile);
    expect(Number.isFinite(est)).toBe(true);
    expect(est).toBeGreaterThan(0);
  });

  it("estimateEta divides candidates by throughput", () => {
    expect(estimateEta(1000, 1000)).toBe(1);
    expect(estimateEta(1000, 200)).toBe(5);
  });

  it("estimateEta guards zero/negative throughput", () => {
    expect(estimateEta(1000, 0)).toBe(0);
    expect(estimateEta(1000, -1)).toBe(0);
  });

  it("fillEstimatedCandidates writes profile.estimated_candidates", () => {
    const profile = makeProfile({ names: ["a", "b"], delimiters: ["_"], appended_numbers: ["26"] });
    const est = estimateSearchSpace(profile);
    fillEstimatedCandidates(profile);
    expect(profile.estimated_candidates).toBe(est);
  });
});
