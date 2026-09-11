// Metamask end-to-end integration test.
//
// Full pipeline against the synthetic tests/fixtures/metamask vaults:
//   detectWallet -> getPlugin("metamask") -> parse -> verify -> decrypt ->
//   (BIP-44 m/44'/60'/0'/0/0 eth address re-derivation, fully offline). Also
//   exercises the text/buffer/path input forms, the legacy data{} shape, and a
//   wrong-password defensiveness check. The fast (4000-iteration) fixtures keep
//   the suite quick; a real MetaMask 600000-iteration round-trip is covered by
//   the unit test. OFFLINE ONLY.

import { describe, it, expect } from "vitest";
import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { join } from "node:path";
import { detectWallet } from "../../src/identify/detector.js";
import { getPlugin } from "../../src/identify/registry.js";
import { MetamaskPlugin } from "../../src/plugins/metamask/plugin.js";

const plugin = new MetamaskPlugin();

const here = fileURLToPath(import.meta.url);
// here = <root>/tests/integration/metamask-e2e.test.ts ; fixtures in <root>/tests/fixtures
const FIX = join(here, "..", "..", "fixtures", "metamask");
const FAST = join(FIX, "test-vault.json");
const DATA = join(FIX, "test-vault-data.json");
const ANSWERS = join(FIX, "test-answers.json");

type Answers = {
  test_password: string;
  test_mnemonic: string;
  expected_eth_address: string;
  expected_private_key: string;
};

function loadAnswers(): Answers {
  return JSON.parse(readFileSync(ANSWERS, "utf8"));
}
function loadFixtureBuffer(): Buffer {
  return Buffer.from(readFileSync(FAST, "utf8"));
}

describe("Metamask — e2e", () => {
  const answers = loadAnswers();
  const json = loadFixtureBuffer();

  describe("detection + registry", () => {
    it("detects the modern vault JSON as metamask with high confidence", () => {
      const det = detectWallet({ kind: "buffer", data: json });
      expect(det.type).toBe("metamask");
      expect(det.confidence).toBeGreaterThanOrEqual(0.9);
    });

    it("resolves the metamask plugin from the registry", () => {
      const fromRegistry = getPlugin("metamask");
      expect(fromRegistry).toBeInstanceOf(MetamaskPlugin);
      expect(fromRegistry.type).toBe("metamask");
    });
  });

  describe("input forms", () => {
    it("parses from buffer, text and path identically", () => {
      const fromBuffer = plugin.parse({ kind: "buffer", data: json });
      const fromText = plugin.parse({ kind: "text", text: readFileSync(FAST, "utf8") });
      const fromPath = plugin.parse({ kind: "path", path: FAST });
      for (const p of [fromBuffer, fromText, fromPath]) {
        expect(p.walletType).toBe("metamask");
        expect(plugin.verify(answers.test_password, p)).toEqual({ found: true });
      }
    });
  });

  describe("full pipeline: parse -> verify -> decrypt", () => {
    it("recovers the mnemonic and the offline-derived eth address", () => {
      const params = plugin.parse({ kind: "buffer", data: json });

      // Fast-path verification.
      expect(plugin.verify(answers.test_password, params)).toEqual({ found: true });
      expect(plugin.verify("not-the-password", params)).toEqual({ found: false });

      // Full decryption.
      const result = plugin.decrypt(answers.test_password, params);
      expect(result.walletType).toBe("metamask");
      expect(result.password).toBe(answers.test_password);
      expect(result.mnemonic).toBe(answers.test_mnemonic);

      // BIP-44 m/44'/60'/0'/0/0 eth address, derived fully offline.
      const eth = result.addresses.find((a) => a.chain === "eth");
      expect(eth?.address).toBe(answers.expected_eth_address);
      expect(result.privateKeys[0]).toBe(answers.expected_private_key);
    });

    it("round-trips the legacy data{} shape", () => {
      const params = plugin.parse({ kind: "path", path: DATA });
      expect(plugin.verify(answers.test_password, params)).toEqual({ found: true });
      const result = plugin.decrypt(answers.test_password, params);
      expect(result.mnemonic).toBe(answers.test_mnemonic);
      expect((result.raw as Record<string, unknown>).shape).toBe("data");
      expect(result.addresses.find((a) => a.chain === "eth")?.address).toBe(
        answers.expected_eth_address
      );
    });
  });

  describe("defensiveness", () => {
    it("never throws on a wrong password (verify or decrypt)", () => {
      const params = plugin.parse({ kind: "buffer", data: json });
      expect(() => plugin.verify("wrong", params)).not.toThrow();
      expect(() => plugin.decrypt("wrong", params)).not.toThrow();
      const result = plugin.decrypt("wrong", params);
      expect(result.mnemonic).toBeNull();
      expect(result.addresses.length).toBe(0);
      expect((result.raw as Record<string, unknown>).found).toBe(false);
    });
  });
});
