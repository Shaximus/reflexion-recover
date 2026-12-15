// Seed recovery tests (brief A4 — five cases).
//
// OFFLINE ONLY: no network access; every address is derived locally.
//
// Round-1 review fix adds case 6: BTC derivation (deriveBtc) pinned against
// the PUBLISHED BIP-84 test vector — the asserted addresses come from the
// bitcoin/bips spec, not from local derivation. See the comment above the
// test for the vector source and the seed-pairing proof.
//
// Fixture values were derived LOCALLY and verified before hardcoding:
//   - ORACLE_COSMOS: the oracle mnemonic through the exact Slip10 + bech32
//     pipeline the Keplr plugin uses. The pipeline itself is cross-checked in
//     tests/unit/keplr-kdf.test.ts against tests/fixtures/keplr/test-answers.json
//     (abandon×11 about -> cosmos19rl4...), which this file also uses as a
//     known-but-wrong address for the not-found case.
//   - ETH_FIXTURE_ADDRESS: the abandon×11 about vector through ethers v6
//     HDNodeWallet at m/44'/60'/0'/0/0.
// The Keplr oracle vault fixture (/home/shax/Desktop/keplr_carved) is MISSING
// on this machine, so nothing here depends on it — the oracle mnemonic TEXT is
// all that is needed (it is a valid BIP-39 phrase with its own checksum).

import { describe, it, expect } from "vitest";
import { mnemonicToSeedSync, validateMnemonic } from "bip39";

import {
  recoverSeed,
  generateSeedCandidates,
  englishWordlist,
} from "../../src/seed-recover/engine.js";
import { deriveAddresses } from "../../src/seed-recover/derive.js";

const ORACLE_MNEMONIC =
  "fortune balcony kiss bottom dream obey repair legal actress hurdle offer dry";

/** Oracle mnemonic -> m/44'/118'/0'/0/0 (derived + pipeline-verified locally). */
const ORACLE_COSMOS = "cosmos1nptjyl3hlhnkm786cm98q5rcgje9c7xmjmd456";

/** abandon×11 about -> same pipeline; pinned by tests/fixtures/keplr/test-answers.json. */
const FIXTURE_COSMOS = "cosmos19rl4cm2hmr8afy4kldpxz3fka4jguq0auqdal4";

/** The canonical BIP-39 test vector; valid 12-word phrase. */
const ETH_FIXTURE_MNEMONIC =
  "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";

/** abandon×11 about -> m/44'/60'/0'/0/0 (ethers v6 HDNodeWallet, derived locally). */
const ETH_FIXTURE_ADDRESS = "0x9858EfFD232B4033E47d90003D41EC34EcaEda94";



function oracleWithWord2Unknown(): string[] {
  const words = ORACLE_MNEMONIC.split(" ");
  words[1] = "?";
  return words;
}

describe("seed-recover — brief A4 test cases", () => {
  it("1. recovers the oracle mnemonic from ONE missing word (cosmos address oracle)", async () => {
    // Word 2 ("balcony") removed; inference from the "?" marker.
    const result = await recoverSeed({
      phrase: oracleWithWord2Unknown(),
      knownAddress: ORACLE_COSMOS,
      coin: "cosmos",
    });

    expect(result.found).toBe(true);
    expect(result.mnemonic).toBe(ORACLE_MNEMONIC);
    // Found => the scan stops at the match: 1 <= tested <= the full 2048 space.
    expect(result.candidatesTested).toBeGreaterThanOrEqual(1);
    expect(result.candidatesTested).toBeLessThanOrEqual(2048);
    expect(result.elapsedMs).toBeGreaterThanOrEqual(0);
  }, 60_000);

  it("2. recovers a one-word-missing mnemonic for ETH (explicit --positions)", async () => {
    // Same recovery driven by explicit positions instead of marker inference:
    // word 2 blanked AND listed, exercising the --positions path.
    const words = ETH_FIXTURE_MNEMONIC.split(" ");
    words[1] = "?";

    const result = await recoverSeed({
      phrase: words,
      knownAddress: ETH_FIXTURE_ADDRESS,
      coin: "eth",
      positions: [2], // 1-indexed
    });

    expect(result.found).toBe(true);
    expect(result.mnemonic).toBe(ETH_FIXTURE_MNEMONIC);
    expect(result.candidatesTested).toBeGreaterThanOrEqual(1);
    expect(result.candidatesTested).toBeLessThanOrEqual(2048);
  }, 60_000);

  it("3. the generator skips >99% of candidates via the in-generator checksum filter", async () => {
    // A 24-word phrase carries an 8-bit BIP-39 checksum: only ~1/256 of
    // combinations pass it. Two unknowns over a truncated 64-word subset give
    // 64^2 = 4096 combinations, ~16 checksum-valid — deterministic, fast, and
    // it pins the generator contract: ONLY checksum-valid candidates are
    // yielded, and the stats counters match exactly what was yielded.
    const wl = englishWordlist();
    const subset = wl.slice(0, 64);
    const phrase = subset.slice(0, 24); // known words stay inside the subset
    const unknowns = [1, 4]; // 0-indexed positions replaced by candidates
    phrase[1] = "?";
    phrase[4] = "?";

    const stats = { examined: 0, valid: 0 };
    const gen = generateSeedCandidates(phrase, unknowns, subset, stats);

    let yielded = 0;
    for await (const candidate of gen) {
      yielded += 1;
      // Contract: everything yielded is a valid mnemonic ...
      expect(validateMnemonic(candidate, subset)).toBe(true);
      // ... and differs from the template ONLY at the unknown positions.
      const got = candidate.split(" ");
      expect(got).toHaveLength(24);
      for (let i = 0; i < 24; i++) {
        if (!unknowns.includes(i)) expect(got[i]).toBe(phrase[i]);
      }
    }

    expect(stats.examined).toBe(64 * 64); // every combination examined exactly once
    expect(stats.valid).toBe(yielded); // stats match what was yielded
    expect(yielded).toBeGreaterThan(0);
    // >99% skipped: the checksum filter rejected all but a tiny fraction
    // (expected ~4096/256 = 16; threshold 40 is ~6 sigma out).
    expect(yielded).toBeLessThanOrEqual(Math.floor(stats.examined * 0.01));
  }, 60_000);

  it("4. rejects more than 4 unknown positions with a clear error", async () => {
    const words = ORACLE_MNEMONIC.split(" ");
    for (const i of [1, 3, 5, 7, 9]) words[i] = "?"; // five unknowns

    await expect(
      recoverSeed({
        phrase: words,
        knownAddress: ORACLE_COSMOS,
        coin: "cosmos",
      })
    ).rejects.toThrow(/too many unknowns — search space exceeds feasible bounds/);
  });

  it("5. reports not-found for a valid mnemonic that never derives the given address", async () => {
    // ORACLE_COSMOS is a valid cosmos address, but it was derived from a
    // DIFFERENT mnemonic — no candidate may match it (no false positives).
    const result = await recoverSeed({
      phrase: oracleWithWord2Unknown(),
      knownAddress: FIXTURE_COSMOS,
      coin: "cosmos",
    });

    expect(result.found).toBe(false);
    expect(result.mnemonic).toBeNull();
    // The full search space was still examined before giving up.
    expect(result.candidatesTested).toBe(2048);
  }, 60_000);
});

describe("seed-recover — BTC derivation pinned against the published BIP-84 vector (round-1 fix)", () => {
  it("6. derives the BIP-84 native-segwit addresses matching the published vector", () => {
    // Independent anchor — BIP-84 official test vectors, fetched 2026-12-15
    // from https://github.com/bitcoin/bips/blob/master/bip-0084.mediawiki
    // (account 0):
    //   m/84'/0'/0'/0/0 -> bc1qcr8te4kr609gcawutmrza0j4xv80jy8z306fyu
    //     (the spec also publishes this address's pubkey,
    //      0330d54fd0dd420a6e5f8d3624f5f3482cae350f79d5f0753bf5beef9c2d91af3c)
    //   m/84'/0'/0'/0/1 -> bc1qnjg0jd8228aq7egyzacy8cys3knf9xvrerkf9g
    //
    // Vector input: the spec's vector section lists mnemonic "abandon×11
    // about" with NO passphrase; per BIP-39 the default is the empty string.
    // Pairing proof (checked when writing this test): the empty-passphrase
    // seed (5eb00bbd...e38e4) derives the spec's published pubkey byte-for-
    // byte and both published addresses. The TREZOR-passphrase seed from the
    // BIP-39 reference vectors (c55257c3...463b04) and the BIP-32 seed
    // 000102...0e0f are DIFFERENT seeds with different addresses — they do
    // not match this vector.
    //
    // Nothing asserted here is derived locally first: the expected addresses
    // come from the published spec, so a systematically wrong deriveBtc()
    // (wrong network object, broken BIP-32 backend) fails this pin.
    const seed = mnemonicToSeedSync(ETH_FIXTURE_MNEMONIC); // same canonical phrase, no passphrase
    const addrs = deriveAddresses(seed, "btc", 2);

    const first = addrs.find((a) => a.path === "m/84'/0'/0'/0/0");
    const second = addrs.find((a) => a.path === "m/84'/0'/0'/0/1");

    expect(first?.format).toBe("native-segwit");
    expect(first?.address).toBe("bc1qcr8te4kr609gcawutmrza0j4xv80jy8z306fyu");
    expect(second?.format).toBe("native-segwit");
    expect(second?.address).toBe("bc1qnjg0jd8228aq7egyzacy8cys3knf9xvrerkf9g");
  });
});