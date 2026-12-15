// Brain-wallet cracking tests (brief D3 — three cases).
//
// OFFLINE ONLY: no network access; every address is derived locally.
//
// Provenance of the pinned values (verified BEFORE hardcoding):
//   - SHA256("correct horse battery staple") = c4bbcb1f...39a8a (the widely
//     published value; independently reproducible with node:crypto).
//   - The PUBLISHED BTC address 1JwSSubhmg6iPtRjtyqhUYYH7bZg3Lfy1T is the
//     UNCOMPRESSED P2PKH of that key; the compressed P2PKH is
//     1C7zdTfnkzmr13HfA2vNm5SJYRK6nEKyq8. Sources:
//       https://bitcoin.stackexchange.com/questions/28286/compressed-keys-default-for-brainwallet
//       https://privatekeys.pw/address/bitcoin/1JwSSubhmg6iPtRjtyqhUYYH7bZg3Lfy1T
//     Both formats are asserted below against the locally derived values.
//   - The ETH address 0xDCCD62d450c645f6437680b8A4DaA098396DcE0e is pinned as
//     a LOCALLY-VERIFIED value (no canonical published example found): the
//     derivation chain is SHA256(passphrase) -> SigningKey -> keccak256 of
//     the uncompressed pubkey (x||y) -> last 20 bytes, computed once with
//     ethers v6 computeAddress and cross-checked with an independent
//     tiny-secp256k1 pointFromScalar + ethers keccak256 derivation.

import { describe, it, expect, beforeAll, afterAll } from "vitest";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

import {
  brainWalletKey,
  isKeyInRange,
  deriveBrainWalletAddresses,
  crackBrainWallet,
} from "../../src/brain-wallet/engine.js";
import { makeProfile } from "./profile-factory.js";

/** The famous xkcd passphrase — the canonical brain-wallet example. */
const FAMOUS_PASSPHRASE = "correct horse battery staple";

/** SHA256(FAMOUS_PASSPHRASE), hex — published brain-wallet reference value. */
const FAMOUS_KEY_HEX =
  "c4bbcb1fbec99d65bf59d85c8cb62ee2db963f0fe106f483d9afa73bd4e39a8a";

/**
 * The PUBLISHED BTC address for FAMOUS_PASSPHRASE: uncompressed P2PKH
 * (see provenance header). Compressed P2PKH pinned alongside.
 */
const FAMOUS_BTC_UNCOMPRESSED = "1JwSSubhmg6iPtRjtyqhUYYH7bZg3Lfy1T";
const FAMOUS_BTC_COMPRESSED = "1C7zdTfnkzmr13HfA2vNm5SJYRK6nEKyq8";

/**
 * The ETH address for FAMOUS_PASSPHRASE — locally verified (see provenance
 * header): SHA256 -> SigningKey -> keccak256(x||y)[-20:].
 */
const FAMOUS_ETH = "0xDCCD62d450c645f6437680b8A4DaA098396DcE0e";

/** A different passphrase whose BTC address the case-2 engine must find. */
const ORACLE_PASSPHRASE = "MirrorBreak77#";

/** Oracle address: uncompressed P2PKH of SHA256(ORACLE_PASSPHRASE), derived
 *  locally once via the same pipeline the engine runs (not published). */
const ORACLE_BTC_ADDRESS = deriveBrainWalletAddresses(
  brainWalletKey(ORACLE_PASSPHRASE),
  "btc"
).find((d) => d.format === "legacy-uncompressed")?.address;

let dir: string;

/** Write a profile to a temp file; returns its path. */
function writeProfile(name: string, guesses: string[]): string {
  const path = join(dir, name);
  writeFileSync(path, JSON.stringify(makeProfile({ direct_guesses: guesses })));
  return path;
}

beforeAll(() => {
  dir = mkdtempSync(join(tmpdir(), "brain-wallet-"));
});

afterAll(() => {
  rmSync(dir, { recursive: true, force: true });
});

describe("brain-crack — brief D3 test cases", () => {
  it("1. known brain wallet: SHA256('correct horse battery staple') reproduces the published BTC address", () => {
    // Pin the KDF: SHA256(passphrase, utf8) as the raw 32-byte private key.
    const key = brainWalletKey(FAMOUS_PASSPHRASE);
    expect(key.toString("hex")).toBe(FAMOUS_KEY_HEX);
    expect(key).toHaveLength(32);
    expect(isKeyInRange(key)).toBe(true);

    const addresses = deriveBrainWalletAddresses(key, "btc");
    const formats = new Set(addresses.map((d) => d.format));
    // Every standard brain-wallet format is covered (brief D2).
    expect(formats).toEqual(
      new Set(["legacy-uncompressed", "legacy-compressed", "native-segwit", "nested-segwit"])
    );
    // The published address — UNCOMPRESSED P2PKH — matches (see header).
    expect(
      addresses.find((d) => d.format === "legacy-uncompressed")?.address
    ).toBe(FAMOUS_BTC_UNCOMPRESSED);
    // The compressed P2PKH matches the published compressed form.
    expect(
      addresses.find((d) => d.format === "legacy-compressed")?.address
    ).toBe(FAMOUS_BTC_COMPRESSED);
  });

  it("2. profile-driven recovery: the engine finds the passphrase from direct_guesses (BTC oracle)", async () => {
    expect(ORACLE_BTC_ADDRESS).toBeDefined();

    // The passphrase is buried behind a decoy guess. The generator yields in
    // SCORE order (10k chunks, src/candidates/generator.ts), so the guess can
    // surface anywhere within the profile's whole candidate space — here 9
    // candidates total (2 direct guesses + 7 keyboard walks).
    const profileFile = writeProfile("found.json", ["warmup-decoy", ORACLE_PASSPHRASE]);

    const result = await crackBrainWallet({
      knownAddress: ORACLE_BTC_ADDRESS ?? "",
      coin: "btc",
      profileFile,
    });

    expect(result.found).toBe(true);
    expect(result.passphrase).toBe(ORACLE_PASSPHRASE);
    expect(result.candidatesTested).toBeGreaterThanOrEqual(1);
    expect(result.candidatesTested).toBeLessThanOrEqual(9);
    // SHA256 outputs are effectively never out of [1, n-1].
    expect(result.invalidKeysSkipped).toBe(0);
    expect(result.elapsedMs).toBeGreaterThanOrEqual(0);
    expect(result.throughput).toBeGreaterThan(0);
  }, 60_000);

  it("3. ETH brain wallet: SHA256(passphrase) -> SigningKey -> address pins the locally-verified value", () => {
    const key = brainWalletKey(FAMOUS_PASSPHRASE);
    const addresses = deriveBrainWalletAddresses(key, "eth");
    expect(addresses).toHaveLength(1);
    expect(addresses[0]?.format).toBe("eth-secp256k1");
    // Locally-verified pin (see provenance header): the keccak256-derived
    // EIP-55 checksummed address of the uncompressed secp256k1 pubkey.
    expect(addresses[0]?.address).toBe(FAMOUS_ETH);
  });
});