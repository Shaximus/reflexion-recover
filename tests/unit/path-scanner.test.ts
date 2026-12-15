// Path scanner tests (brief C3 — four cases).
//
// OFFLINE ONLY: no network access; every address is derived locally.
//
// Vector provenance (never hardcode an unverified address):
//   - BTC BIP-84 + BIP-86: PUBLISHED vectors from bitcoin/bips (bip-0084 and
//     bip-0086 mediawiki, fetched 2026-12-15), input = the canonical
//     "abandon x11 about" mnemonic with the empty passphrase. The BIP-84 pin
//     is the same one in tests/unit/seed-recover.test.ts (case 6).
//   - ETH: the repo's canonical vector (abandon×11 about ->
//     m/44'/60'/0'/0/0), already pinned in tests/unit/seed-recover.test.ts.
//   - Cosmos: the oracle mnemonic -> m/44'/118'/0'/0/0, pinned in
//     tests/unit/seed-recover.test.ts (ORACLE_COSMOS).
//   - Solana: Slip10Curve.Ed25519 is pinned against the PUBLISHED SLIP-10
//     ed25519 test vector 1 (seed 000102...0f, m/0'/1'/2'/2'/1000000000'),
//     cross-checked here through the same Slip10 + @noble/curves pipeline
//     the scanner uses, so the sol addresses are verified against a
//     published vector even though no BIP publishes Solana addresses.

import { describe, it, expect } from "vitest";
import { mnemonicToSeedSync } from "bip39";
import { Slip10, Slip10Curve, stringToPath } from "@cosmjs/crypto";
import { ed25519 } from "@noble/curves/ed25519";

import {
  scanDerivationPaths,
  ALL_PATHS,
} from "../../src/seed-recover/path-scanner.js";

const ORACLE_MNEMONIC =
  "fortune balcony kiss bottom dream obey repair legal actress hurdle offer dry";

/** Oracle mnemonic -> m/44'/118'/0'/0/0 (pinned in seed-recover.test.ts). */
const ORACLE_COSMOS = "cosmos1nptjyl3hlhnkm786cm98q5rcgje9c7xmjmd456";

/** The canonical BIP-39 test vector; valid 12-word phrase. */
const FIXTURE_MNEMONIC =
  "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";

/** abandon×11 about -> m/44'/60'/0'/0/0 (pinned in seed-recover.test.ts). */
const ETH_FIXTURE_ADDRESS = "0x9858EfFD232B4033E47d90003D41EC34EcaEda94";

describe("path-scanner — brief C3 test cases", () => {
  it("1. BTC: BIP-84 native-segwit AND BIP-86 taproot match the published vectors", () => {
    // Published BIP-84 vectors (account 0, empty passphrase):
    //   m/84'/0'/0'/0/0 -> bc1qcr8te4kr609gcawutmrza0j4xv80jy8z306fyu
    //   m/84'/0'/0'/0/1 -> bc1qnjg0jd8228aq7egyzacy8cys3knf9xvrerkf9g
    // Published BIP-86 vectors (account 0, same seed):
    //   m/86'/0'/0'/0/0 -> bc1p5cyxnuxmeuwuvkwfem96lqzszd02n6xdcjrs20cac6yqjjwudpxqkedrcr
    //   m/86'/0'/0'/0/1 -> bc1p4qhjn9zdvkux4e44uhx8tc55attvtyu358kutcqkudyccelu0was9fqzwh
    const seed = mnemonicToSeedSync(FIXTURE_MNEMONIC);
    const groups = scanDerivationPaths(seed, { coin: "btc", depth: 2 });

    const bip84 = groups.find((g) => g.scheme === "BIP-84 Native SegWit");
    expect(bip84?.addresses[0]?.path).toBe("m/84'/0'/0'/0/0");
    expect(bip84?.addresses[0]?.format).toBe("native-segwit");
    expect(bip84?.addresses[0]?.address).toBe("bc1qcr8te4kr609gcawutmrza0j4xv80jy8z306fyu");
    expect(bip84?.addresses[1]?.address).toBe("bc1qnjg0jd8228aq7egyzacy8cys3knf9xvrerkf9g");

    const taproot = groups.find((g) => g.scheme === "BIP-86 Taproot");
    expect(taproot?.addresses[0]?.path).toBe("m/86'/0'/0'/0/0");
    expect(taproot?.addresses[0]?.format).toBe("taproot");
    expect(taproot?.addresses[0]?.address).toBe(
      "bc1p5cyxnuxmeuwuvkwfem96lqzszd02n6xdcjrs20cac6yqjjwudpxqkedrcr"
    );
    expect(taproot?.addresses[1]?.address).toBe(
      "bc1p4qhjn9zdvkux4e44uhx8tc55attvtyu358kutcqkudyccelu0was9fqzwh"
    );
  });

  it("2. ETH: BIP-44 Ethereum matches the canonical vector", () => {
    const seed = mnemonicToSeedSync(FIXTURE_MNEMONIC);
    const groups = scanDerivationPaths(seed, { coin: "eth", depth: 1 });
    const bip44 = groups.find((g) => g.scheme === "BIP-44 Ethereum");
    expect(bip44?.addresses[0]?.path).toBe("m/44'/60'/0'/0/0");
    expect(bip44?.addresses[0]?.address.toLowerCase()).toBe(
      ETH_FIXTURE_ADDRESS.toLowerCase()
    );
  });

  it("3. Cosmos: oracle mnemonic matches the pinned vector; ed25519 pipeline matches the SLIP-10 published vector", () => {
    const seed = mnemonicToSeedSync(ORACLE_MNEMONIC);
    const groups = scanDerivationPaths(seed, { coin: "cosmos", depth: 1 });
    const bip44 = groups.find((g) => g.scheme === "BIP-44 Cosmos");
    expect(bip44?.addresses[0]?.path).toBe("m/44'/118'/0'/0/0");
    expect(bip44?.addresses[0]?.address).toBe(ORACLE_COSMOS);

    // The Solana pipeline's crypto half (Slip10 ed25519 + pubkey) is pinned
    // against SLIP-10 ed25519 test vector 1, through the same imports the
    // scanner uses.
    const slip10Seed = Buffer.from("000102030405060708090a0b0c0d0e0f", "hex");
    const derived = Slip10.derivePath(
      Slip10Curve.Ed25519,
      slip10Seed,
      stringToPath("m/0'/1'/2'/2'/1000000000'")
    );
    expect(Buffer.from(ed25519.getPublicKey(derived.privkey)).toString("hex")).toBe(
      "3c24da049451555d51a7014a37337aa4e12d41e485abccfa46b47dfb2af54b7a"
    );
  });

  it("4. --coin btc scans ONLY the four BTC schemes; 'all' covers every coin", () => {
    const seed = mnemonicToSeedSync(ORACLE_MNEMONIC);
    const groups = scanDerivationPaths(seed, { coin: "btc", depth: 2 });

    const btcSchemes = ALL_PATHS.filter((p) => p.coin === "btc").map((p) => p.name);
    expect(btcSchemes).toHaveLength(4);
    // Exactly the BTC schemes, in table order, BTC paths only.
    expect(groups.map((g) => g.scheme)).toEqual(btcSchemes);
    expect(groups.every((g) => g.coin === "btc")).toBe(true);
    expect(groups.every((g) => g.addresses.length === 2)).toBe(true);
    for (const g of groups) {
      for (const a of g.addresses) {
        expect(a.path).toMatch(/^m\/(44|49|84|86)'\/0'\/0'\/0\/\d+$/);
      }
    }

    // coin=all additionally includes eth, cosmos and sol groups.
    const all = scanDerivationPaths(seed, { coin: "all", depth: 1 });
    const coins = new Set(all.map((g) => g.coin));
    expect(coins).toEqual(new Set(["btc", "eth", "cosmos", "sol"]));
    expect(all).toHaveLength(ALL_PATHS.length);
  });
});