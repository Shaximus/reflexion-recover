// Leap Wallet alias tests (task-h H4).
//
// Decision: Leap is a Keplr fork; a Leap vault is Keplr-shaped, so the
// detector classifies it as "keplr" and KeplrPlugin's decryptor accepts it.
// The registry additionally maps the "leap" WalletType to the SAME Keplr
// plugin instance shape, so callers can request the Leap decryptor
// explicitly. These tests prove the alias works end-to-end against the
// existing synthetic Keplr fixture (vault + known answers).
//
// OFFLINE ONLY.

import { describe, it, expect } from "vitest";
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { fileURLToPath } from "node:url";

import { getPlugin } from "../../src/identify/registry.js";
import { KeplrPlugin } from "../../src/plugins/keplr/plugin.js";

const here = fileURLToPath(import.meta.url);
const FIXTURE = join(here, "..", "..", "fixtures", "keplr", "test-vault.json");
const ANSWERS = join(here, "..", "..", "fixtures", "keplr", "test-answers.json");

function loadAnswers(): { test_password: string; test_mnemonic: string } {
  return JSON.parse(readFileSync(ANSWERS, "utf8"));
}

describe("Leap alias (Keplr fork)", () => {
  it("getPlugin(\"leap\") resolves to a Keplr decryptor", () => {
    const leap = getPlugin("leap");
    expect(leap).toBeInstanceOf(KeplrPlugin);
    // The alias reuses the Keplr module, so the type stays "keplr" —
    // documented decision, not a bug.
    expect(leap.type).toBe("keplr");
    expect(leap.displayName).toContain("Keplr");
  });

  it("cracks + decrypts a Keplr-format vault through the leap alias", () => {
    const answers = loadAnswers();
    const leap = getPlugin("leap");
    const params = leap.parse({ kind: "path", path: FIXTURE });
    expect(leap.verify(answers.test_password, params).found).toBe(true);
    const result = leap.decrypt(answers.test_password, params);
    expect(result.mnemonic).toBe(answers.test_mnemonic);
  });
});