import { describe, it, expect } from "vitest";
import { existsSync, readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { join } from "node:path";
import { KeplrPlugin } from "../../src/plugins/keplr/plugin.js";
import type { WalletInput } from "../../src/types/wallet.js";

const plugin = new KeplrPlugin();

// The REAL, PROVEN oracle (non-negotiable acceptance criterion).
const ORACLE_PATH = "/home/shax/Desktop/keplr_carved/vault_extracted.json";
const ORACLE_PASSWORD = "G0ku_V3g3ta_Jinw00";
const ORACLE_MNEMONIC =
  "fortune balcony kiss bottom dream obey repair legal actress hurdle offer dry";

const here = fileURLToPath(import.meta.url);
// here = <root>/tests/unit/keplr-kdf.test.ts ; fixtures live in <root>/tests/fixtures
const FIXTURE = join(here, "..", "..", "fixtures", "keplr", "test-vault.json");
const ANSWERS = join(here, "..", "..", "fixtures", "keplr", "test-answers.json");

function parseFrom(input: WalletInput) {
  return plugin.parse(input);
}

function loadFixtureText(): string {
  return readFileSync(FIXTURE, "utf8");
}

function loadAnswers(): {
  test_password: string;
  test_mnemonic: string;
  expected_cosmos_address: string;
} {
  return JSON.parse(readFileSync(ANSWERS, "utf8"));
}

describe("Keplr KDF / plugin", () => {
  // Skip when the carved oracle fixture is absent (environment-dependent, not a regression).
  describe.skipIf(!existsSync(ORACLE_PATH))("real oracle (/home/shax/Desktop/keplr_carved)", () => {
    it("verifies the correct password -> found:true", () => {
      const params = parseFrom({ kind: "path", path: ORACLE_PATH });
      expect(params.walletType).toBe("keplr");
      expect(plugin.verify(ORACLE_PASSWORD, params)).toEqual({ found: true });
    });

    it("rejects a wrong password -> found:false, without throwing", () => {
      const params = parseFrom({ kind: "path", path: ORACLE_PATH });
      expect(() => plugin.verify("wrongpassword", params)).not.toThrow();
      expect(plugin.verify("wrongpassword", params)).toEqual({ found: false });
      // A second wrong password must also be false (no false positives).
      expect(plugin.verify("G0ku_V3g3ta_Jinw00X", params)).toEqual({ found: false });
    });

    it("decrypts to the exact oracle mnemonic", () => {
      const params = parseFrom({ kind: "path", path: ORACLE_PATH });
      const result = plugin.decrypt(ORACLE_PASSWORD, params);
      expect(result.mnemonic).toBe(ORACLE_MNEMONIC);
      expect(result.walletType).toBe("keplr");
      expect(result.password).toBe(ORACLE_PASSWORD);
      // The oracle stores the cosmos pubkey, so a cosmos address is derived.
      const cosmos = result.addresses.find((a) => a.chain === "cosmos");
      expect(cosmos?.address).toBeTypeOf("string");
      expect(cosmos?.address.startsWith("cosmos1")).toBe(true);
    });
  });

  describe("synthetic fixture (tests/fixtures/keplr)", () => {
    it("round-trips: verify + decrypt yields the known test mnemonic", () => {
      const answers = loadAnswers();
      const params = parseFrom({ kind: "buffer", data: Buffer.from(loadFixtureText(), "utf8") });
      expect(plugin.verify(answers.test_password, params)).toEqual({ found: true });

      const result = plugin.decrypt(answers.test_password, params);
      expect(result.mnemonic).toBe(answers.test_mnemonic);
      const cosmos = result.addresses.find((a) => a.chain === "cosmos");
      expect(cosmos?.address).toBe(answers.expected_cosmos_address);
    });

    it("rejects a wrong password on the synthetic fixture", () => {
      const params = parseFrom({ kind: "text", text: loadFixtureText() });
      expect(plugin.verify("not-the-password", params)).toEqual({ found: false });
    });

    it("strips the __uint8array__ prefix (parse handles the extracted form)", () => {
      const params = parseFrom({ kind: "text", text: loadFixtureText() });
      // decrypt must succeed end-to-end, which only happens if the prefix was stripped.
      const answers = loadAnswers();
      const result = plugin.decrypt(answers.test_password, params);
      expect(result.mnemonic).toBe(answers.test_mnemonic);
    });
  });
});
