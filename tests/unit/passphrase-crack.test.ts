// Passphrase (25th word) cracking tests (brief B3 — three cases).
//
// OFFLINE ONLY: no network access; every address is derived locally.
//
// Fixture values were derived LOCALLY and verified before hardcoding:
//   - The expected cosmos addresses come from the oracle mnemonic through
//     mnemonicToSeedSync + the derive.ts Slip10 + bech32 pipeline (same
//     pipeline pinned in seed-recover.test.ts and keplr-kdf.test.ts). Since
//     the deliverable IS the passphrase KDF (PBKDF2-HMAC-SHA512, 2048 iters),
//     case 1 additionally pins the KDF itself against the PUBLISHED BIP-39
//     TREZOR-passphrase vector — nothing asserted there is derived locally.

import { describe, it, expect, beforeAll, afterAll } from "vitest";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

import { mnemonicToSeedSync } from "bip39";

import { crackPassphrase } from "../../src/seed-recover/passphrase-engine.js";
import { deriveAddresses } from "../../src/seed-recover/derive.js";
import { makeProfile } from "./profile-factory.js";

const ORACLE_MNEMONIC =
  "fortune balcony kiss bottom dream obey repair legal actress hurdle offer dry";

/** The passphrase this test cracks (the "secret"). */
const PASSPHRASE = "MirrorBreak77#";

/**
 * ORACLE_COSMOS: oracle mnemonic + PASSPHRASE -> m/44'/118'/0'/0/0
 * (derived locally via mnemonicToSeedSync + derive.ts).
 */
const ORACLE_COSMOS = deriveAddresses(
  mnemonicToSeedSync(ORACLE_MNEMONIC, PASSPHRASE),
  "cosmos",
  1
)[0]?.address;

/**
 * A DIFFERENT cosmos address for the same oracle mnemonic — derived from a
 * passphrase the not-found profile cannot produce.
 */
const OTHER_PASSPHRASE_COSMOS = deriveAddresses(
  mnemonicToSeedSync(ORACLE_MNEMONIC, "Zebra#99x"),
  "cosmos",
  1
)[0]?.address;

/** The canonical BIP-39 test vector; valid 12-word phrase. */
const ETH_FIXTURE_MNEMONIC =
  "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";

/**
 * The PUBLISHED BIP-39 seed vector for ETH_FIXTURE_MNEMONIC with passphrase
 * "TREZOR" (bitcoin/bips, bip-0039 reference vectors). Pinning it here pins
 * the exact KDF the cracking loop uses: PBKDF2-HMAC-SHA512, 2048 iterations,
 * salt = "mnemonic" + passphrase.
 */
const TREZOR_SEED_HEX =
  "c55257c360c07c72029aebc1b53c05ed0362ada38ead3e3e9efa3708e53495531f09a6987599d18264c1e1c92f2cf141630c7a3c4ab7c81b2f001698e7463b04";

let dir: string;

/** Write a profile to a temp file; returns its path. */
function writeProfile(name: string, guesses: string[]): string {
  const path = join(dir, name);
  writeFileSync(path, JSON.stringify(makeProfile({ direct_guesses: guesses })));
  return path;
}

beforeAll(() => {
  dir = mkdtempSync(join(tmpdir(), "passphrase-crack-"));
});

afterAll(() => {
  rmSync(dir, { recursive: true, force: true });
});

describe("passphrase-crack — brief B3 test cases", () => {
  it("1. finds the known passphrase from a profile direct_guesses (cosmos oracle)", async () => {
    expect(ORACLE_COSMOS).toBeDefined();
    expect(OTHER_PASSPHRASE_COSMOS).toBeDefined();

    // The passphrase is buried behind a decoy guess. The generator yields in
    // SCORE order (10k chunks, src/candidates/generator.ts), so the guess can
    // surface anywhere within the profile's whole candidate space — here 9
    // candidates total (2 direct guesses + 7 keyboard walks).
    const profileFile = writeProfile("found.json", ["warmup-decoy", PASSPHRASE]);

    const result = await crackPassphrase({
      mnemonic: ORACLE_MNEMONIC,
      knownAddress: ORACLE_COSMOS ?? "",
      coin: "cosmos",
      profileFile,
    });

    expect(result.found).toBe(true);
    expect(result.passphrase).toBe(PASSPHRASE);
    expect(result.candidatesTested).toBeGreaterThanOrEqual(1);
    expect(result.candidatesTested).toBeLessThanOrEqual(9);
    expect(result.elapsedMs).toBeGreaterThanOrEqual(0);
    expect(result.throughput).toBeGreaterThan(0);

    // Published-vector pin: the cracking KDF (mnemonicToSeedSync) reproduces
    // the BIP-39 spec's TREZOR-passphrase seed byte-for-byte.
    expect(mnemonicToSeedSync(ETH_FIXTURE_MNEMONIC, "TREZOR").toString("hex")).toBe(
      TREZOR_SEED_HEX
    );
  }, 60_000);

  it("2. reports not-found when the profile cannot produce the passphrase", async () => {
    expect(OTHER_PASSPHRASE_COSMOS).toBeDefined();

    // The known address was derived with "Zebra#99x"; this profile's
    // candidates (1 direct guess + the generator's 7 keyboard walks) can
    // never produce it — no false positives.
    const profileFile = writeProfile("not-found.json", ["not-the-passphrase"]);

    const result = await crackPassphrase({
      mnemonic: ORACLE_MNEMONIC,
      knownAddress: OTHER_PASSPHRASE_COSMOS ?? "",
      coin: "cosmos",
      profileFile,
    });

    expect(result.found).toBe(false);
    expect(result.passphrase).toBeNull();
    // The FULL candidate space was exhausted: 1 direct guess + 7 keyboard
    // walks (KEYBOARD_WALKS in src/candidates/generator.ts), all unique.
    expect(result.candidatesTested).toBe(8);
    expect(result.throughput).toBeGreaterThan(0);
  }, 60_000);

  it("3. rejects an invalid mnemonic with a clear error", async () => {
    const profileFile = writeProfile("invalid.json", [PASSPHRASE]);

    // Valid word list membership, broken checksum: "dry" -> "dryy".
    await expect(
      crackPassphrase({
        mnemonic: ORACLE_MNEMONIC.replace("dry", "dryy"),
        knownAddress: ORACLE_COSMOS ?? "",
        coin: "cosmos",
        profileFile,
      })
    ).rejects.toThrow(/invalid BIP-39 mnemonic/);
  });
});