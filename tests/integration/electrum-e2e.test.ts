// Electrum end-to-end integration test.
//
// Full pipeline against the synthetic tests/fixtures/electrum/test-wallet.json:
//   detectWallet -> getPlugin("electrum") -> parse -> verify -> decrypt ->
//   (address re-derivation offline from the recovered mnemonic). Also exercises
//   the text/buffer/path input forms and a wrong-password defensiveness check.
// OFFLINE ONLY.

import { describe, it, expect } from "vitest";
import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { join } from "node:path";
import { detectWallet } from "../../src/identify/detector.js";
import { getPlugin } from "../../src/identify/registry.js";
import { ElectrumPlugin } from "../../src/plugins/electrum/plugin.js";

const plugin = new ElectrumPlugin();

const here = fileURLToPath(import.meta.url);
// here = <root>/tests/integration/electrum-e2e.test.ts ; fixtures in <root>/tests/fixtures
const FIXTURE = join(here, "..", "..", "fixtures", "electrum", "test-wallet.json");
const ANSWERS = join(here, "..", "..", "fixtures", "electrum", "test-answers.json");

type Answers = {
  test_password: string;
  test_mnemonic: string;
  test_seed: string;
  test_xprv: string;
  expected_legacy_address: string;
  expected_segwit_address: string;
};

function loadAnswers(): Answers {
  return JSON.parse(readFileSync(ANSWERS, "utf8"));
}

function loadFixtureBuffer(): Buffer {
  return Buffer.from(readFileSync(FIXTURE, "utf8"));
}

describe("Electrum — e2e", () => {
  const answers = loadAnswers();
  const json = loadFixtureBuffer();

  describe("detection + registry", () => {
    it("detects the modern wallet JSON as electrum with high confidence", () => {
      const det = detectWallet({ kind: "buffer", data: json });
      expect(det.type).toBe("electrum");
      expect(det.confidence).toBeGreaterThanOrEqual(0.9);
    });

    it("resolves the electrum plugin from the registry", () => {
      const fromRegistry = getPlugin("electrum");
      expect(fromRegistry).toBeInstanceOf(ElectrumPlugin);
    });
  });

  describe("input forms", () => {
    it("parses from buffer, text and path identically", () => {
      const fromBuffer = plugin.parse({ kind: "buffer", data: json });
      const fromText = plugin.parse({ kind: "text", text: readFileSync(FIXTURE, "utf8") });
      const fromPath = plugin.parse({ kind: "path", path: FIXTURE });
      for (const p of [fromBuffer, fromText, fromPath]) {
        expect(p.walletType).toBe("electrum");
        expect(plugin.verify(answers.test_password, p)).toEqual({ found: true });
      }
    });
  });

  describe("full pipeline: parse -> verify -> decrypt", () => {
    it("recovers xprv, mnemonic, seed and derived addresses", () => {
      const params = plugin.parse({ kind: "buffer", data: json });

      // Fast-path verification.
      expect(plugin.verify(answers.test_password, params)).toEqual({ found: true });
      expect(plugin.verify("not-the-password", params)).toEqual({ found: false });

      // Full decryption.
      const result = plugin.decrypt(answers.test_password, params);
      expect(result.walletType).toBe("electrum");
      expect(result.password).toBe(answers.test_password);
      expect(result.xprv).toBe(answers.test_xprv);
      expect(result.mnemonic).toBe(answers.test_mnemonic);

      // Recovered addresses match the offline derivation.
      const legacy = result.addresses.find((a) => a.chain === "bitcoin");
      const segwit = result.addresses.find((a) => a.chain === "bitcoin-segwit");
      expect(legacy?.address).toBe(answers.expected_legacy_address);
      expect(segwit?.address).toBe(answers.expected_segwit_address);
    });
  });

  describe("defensiveness", () => {
    it("never throws on a wrong password (verify or decrypt)", () => {
      const params = plugin.parse({ kind: "buffer", data: json });
      expect(() => plugin.verify("wrong", params)).not.toThrow();
      expect(() => plugin.decrypt("wrong", params)).not.toThrow();
      const result = plugin.decrypt("wrong", params);
      expect(result.xprv).toBeNull();
      expect(result.mnemonic).toBeNull();
      expect(result.addresses.length).toBe(0);
    });

    it("returns raw scheme = 'modern' on a correct decrypt", () => {
      const params = plugin.parse({ kind: "buffer", data: json });
      const result = plugin.decrypt(answers.test_password, params);
      expect((result.raw as Record<string, unknown>).scheme).toBe("modern");
    });
  });
});
