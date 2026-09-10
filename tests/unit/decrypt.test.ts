// Tests for src/decrypt: decryptor, verifier (guide §5.7), confirmRecovery.
//
// All cases run OFFLINE. The "client-provided" expected address is derived
// once from the synthetic fixture's known mnemonic — it is NEVER fetched from
// a network. A wrong password / wrong address / cross-wallet mismatch must
// all fail the independent re-derivation gate.

import { describe, it, expect } from "vitest";
import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { join } from "node:path";
import { KeplrPlugin } from "../../src/plugins/keplr/plugin.js";
import type { DecryptionResult, WalletParams } from "../../src/types/wallet.js";
import {
  decryptWallet,
  verify,
  deriveAddressForMnemonic,
  confirmRecovery,
} from "../../src/decrypt/index.js";

const plugin = new KeplrPlugin();

const here = fileURLToPath(import.meta.url);
// here = <root>/tests/unit/decrypt.test.ts ; fixtures live in <root>/tests/fixtures
const FIXTURE = join(here, "..", "..", "fixtures", "keplr", "test-vault.json");
const ANSWERS = join(here, "..", "..", "fixtures", "keplr", "test-answers.json");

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

function parseFixture(): WalletParams {
  return plugin.parse({ kind: "text", text: loadFixtureText() });
}

describe("decryptor + verifier (guide §5.7) + confirmRecovery", () => {
  const answers = loadAnswers();
  const password = answers.test_password;
  const testMnemonic = answers.test_mnemonic;
  const params = parseFixture();

  // Build the CLIENT-SIDE expected address once, offline, from the known
  // fixture mnemonic — this is what a wallet owner already knows. Cross-check
  // it against the fixture's recorded address to prove the derivation is sound.
  const expectedCosmos = deriveAddressForMnemonic(testMnemonic, "keplr");
  // A genuinely different (but valid) BIP-39 mnemonic, for wrong-answer cases.
  const otherMnemonic =
    "legal winner thank year wave sausage worth useful legal news when penny";
  const otherCosmos = deriveAddressForMnemonic(otherMnemonic, "keplr");

  it("derives the expected cosmos address from the known mnemonic (offline)", () => {
    expect(expectedCosmos).toBe(answers.expected_cosmos_address);
    expect(expectedCosmos?.startsWith("cosmos1")).toBe(true);
  });

  describe("decryptor", () => {
    it("decrypts the synthetic vault to the known mnemonic", async () => {
      const result = await decryptWallet(password, params, plugin);
      expect(result.mnemonic).toBe(testMnemonic);
      expect(result.walletType).toBe("keplr");
      expect(result.password).toBe(password);
    });

    it("returns a result with no mnemonic for a wrong password (defensive)", async () => {
      const result = await decryptWallet("wrong-password", params, plugin);
      expect(result.mnemonic).toBeNull();
    });
  });

  describe("verifier — independent secondary verification", () => {
    const recovered = async (): Promise<DecryptionResult> =>
      decryptWallet(password, params, plugin);

    it("verified:true for the correct recovered mnemonic + correct expected address", async () => {
      const result = await recovered();
      const v = verify(result, expectedCosmos as string);
      expect(v.verified).toBe(true);
      expect(v.details.length).toBeGreaterThan(0);
    });

    it("verified:false for the correct recovered mnemonic + a WRONG expected address", async () => {
      const result = await recovered();
      // A well-formed cosmos address from a *different* mnemonic — a realistic
      // wrong-address case: the re-derived address must not equal it.
      const v = verify(result, otherCosmos as string);
      expect(v.verified).toBe(false);
      expect(v.details).toBe("address mismatch — possible false positive");
    });

    it("cross-wallet guard (1): same mnemonic, different wallet type -> verified:false", async () => {
      const result = await recovered();
      // Simulate "a mnemonic for a DIFFERENT wallet": the recovered cosmos
      // mnemonic re-derived under the Bitcoin chain must not match a cosmos
      // address. Proves the gate is chain-aware, not a blind mnemonic match.
      const wrongWallet: DecryptionResult = {
        ...result,
        walletType: "bitcoin-core",
      };
      const v = verify(wrongWallet, expectedCosmos as string);
      expect(v.verified).toBe(false);
      expect(v.details).toBe("address mismatch — possible false positive");
    });

    it("cross-wallet guard (2): a DIFFERENT mnemonic, same wallet type -> verified:false", async () => {
      const result = await recovered();
      // A genuinely different mnemonic (valid BIP-39, but not the owner's)
      // re-derived for cosmos must not match the owner's expected address.
      const otherWallet: DecryptionResult = {
        ...result,
        mnemonic: otherMnemonic,
      };
      const v = verify(otherWallet, expectedCosmos as string);
      expect(v.verified).toBe(false);
      expect(v.details).toBe("address mismatch — possible false positive");
    });

    it("verified:false when there is no mnemonic (nothing to re-derive from)", async () => {
      const wrong = await decryptWallet("wrong-password", params, plugin);
      const v = verify(wrong, expectedCosmos as string);
      expect(v.verified).toBe(false);
      expect(v.details).toContain("no mnemonic");
    });

    it("verified:false for a wallet type with no BIP-44 re-derivation (bip38)", () => {
      const result: DecryptionResult = {
        password,
        walletType: "bip38",
        mnemonic: testMnemonic,
        privateKeys: [],
        xprv: null,
        addresses: [],
        raw: {},
      };
      const v = verify(result, expectedCosmos as string);
      expect(v.verified).toBe(false);
      expect(v.details).toContain("cannot independently re-derive");
    });
  });

  describe("confirmRecovery — the false-positive gate", () => {
    it("confirmed:true for correct password + correct address", async () => {
      const out = await confirmRecovery(password, params, plugin, expectedCosmos as string);
      expect(out.confirmed).toBe(true);
      expect(out.result.mnemonic).toBe(testMnemonic);
      expect(out.verification.verified).toBe(true);
    });

    it("confirmed:false for correct password + WRONG address", async () => {
      const out = await confirmRecovery(password, params, plugin, otherCosmos as string);
      // Decryption succeeded (mnemonic present) but the independent re-derivation
      // gate rejects it — this IS the false-positive gate.
      expect(out.confirmed).toBe(false);
      expect(out.verification.verified).toBe(false);
      expect(out.verification.details).toBe("address mismatch — possible false positive");
    });

    it("confirmed:false for wrong password + correct address", async () => {
      const out = await confirmRecovery("wrong-password", params, plugin, expectedCosmos as string);
      expect(out.confirmed).toBe(false);
      expect(out.verification.verified).toBe(false);
    });

    it("confirmed:false for correct password + a different-chain address (cross-wallet)", async () => {
      // Client provides a Bitcoin address but the result is a cosmos wallet:
      // the re-derived cosmos address can never equal it.
      const btcExpected = deriveAddressForMnemonic(testMnemonic, "bitcoin-core") as string;
      const out = await confirmRecovery(password, params, plugin, btcExpected);
      expect(out.confirmed).toBe(false);
      expect(out.verification.verified).toBe(false);
    });
  });
});
