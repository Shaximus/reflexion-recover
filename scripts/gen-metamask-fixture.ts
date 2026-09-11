// Synthetic Metamask vault fixture generator.
//
// Produces clean synthetic MetaMask vaults encrypted with the SAME scheme the
// plugin implements (PBKDF2-HMAC-SHA256 + AES-256-GCM, GCM tag as the MAC),
// so verify/decrypt round-trip offline. Emits three vaults + answers:
//
//   test-vault.json        crypto{} shape, 4000 iterations  (fast unit tests)
//   test-vault-600k.json   crypto{} shape, 600000 iterations (real MetaMask default)
//   test-vault-data.json   legacy data{} shape, 4000 iterations
//   test-answers.json      known password / mnemonic / eth address / KDF vector
//
// The vault plaintext is the keyring JSON array MetaMask stores, e.g.
//   [ { "type": "HD Key Tree", "data": { "mnemonic": "..." } } ]
//
// The 600K iteration vault is a ONE-TIME fixture (slow but fine); it proves the
// real MetaMask KDF count round-trips. The bulk of the tests use the 4000
// iteration fixture to keep the suite fast.
//
// Run with:  npx tsx scripts/gen-metamask-fixture.ts

import { writeFileSync, mkdirSync } from "node:fs";
import { join, dirname } from "node:path";
import { fileURLToPath } from "node:url";
import { createHmac } from "node:crypto";
import {
  pbkdf2Sha256,
  aes256GcmEncrypt,
} from "../src/utils/crypto-helpers.js";
import { mnemonicToSeedSync } from "bip39";
import { HDNodeWallet } from "ethers";

const HERE = dirname(fileURLToPath(import.meta.url));
const OUT_DIR = join(HERE, "..", "tests", "fixtures", "metamask");
mkdirSync(OUT_DIR, { recursive: true });

// --- Fixed, deterministic inputs (stable fixture across runs) ---
const PASSWORD = "MetaMask_T3st_2026";
const MNEMONIC =
  "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
const FAST_ITERATIONS = 4000;
const REAL_ITERATIONS = 600_000;

/** Deterministic 12-byte IV from a label (stable across runs). */
function makeIv(label: string): Buffer {
  return createHmac("sha256", "metamask-iv").update(label).digest().subarray(0, 12);
}
/** Deterministic 16-byte salt from a label (stable across runs). */
function makeSalt(label: string): Buffer {
  return createHmac("sha256", "metamask-salt").update(label).digest().subarray(0, 16);
}

/** The vault plaintext MetaMask encrypts: the keyring JSON array. */
function buildKeyringJson(): string {
  return JSON.stringify([
    { type: "HD Key Tree", data: { mnemonic: MNEMONIC, numWords: 12 } },
  ]);
}

/**
 * Encrypt a plaintext under the MetaMask scheme and return the hex cipherText
 * + GCM mac (tag) + the derived key (for a KDF cross-check vector).
 */
function encrypt(
  password: string,
  salt: Buffer,
  iv: Buffer,
  iterations: number,
  plaintext: string
): { cipherText: string; mac: string; derived: string } {
  const derived = pbkdf2Sha256(password, salt, iterations, 32);
  const { ciphertext, tag } = aes256GcmEncrypt(derived, iv, Buffer.from(plaintext, "utf8"));
  return {
    cipherText: ciphertext.toString("hex"),
    mac: tag.toString("hex"),
    derived: derived.toString("hex"),
  };
}

// --- Ethereum address derivation (SAME working chain the plugin uses) ---
// ethers v6 has no HDNodeWallet.fromMnemonic(string) / getSeedFromMnemonic, so
// we go via the BIP-39 seed. This must match the plugin's derivation exactly.
function deriveEth(mnemonic: string): { address: string; privateKey: string } {
  const seed = mnemonicToSeedSync(mnemonic, "");
  const wallet = HDNodeWallet.fromSeed(seed).derivePath("m/44'/60'/0'/0/0");
  return { address: wallet.address, privateKey: wallet.privateKey };
}
const eth = deriveEth(MNEMONIC);

// --- 1. crypto{} shape, fast (4000) iterations ---
const saltFast = makeSalt("crypto-fast");
const ivFast = makeIv("crypto-fast");
const fastEnc = encrypt(PASSWORD, saltFast, ivFast, FAST_ITERATIONS, buildKeyringJson());
const cryptoFastVault = {
  id: "mm-synthetic-fast",
  version: 3,
  crypto: {
    cipherText: fastEnc.cipherText,
    cipher: "aes-256-gcm",
    iv: ivFast.toString("hex"),
    kdf: "pbkdf2",
    kdfparams: { prf: "hmac-sha256", dklen: 32, salt: saltFast.toString("hex"), c: FAST_ITERATIONS },
    mac: fastEnc.mac,
    version: 3,
  },
};
writeFileSync(join(OUT_DIR, "test-vault.json"), JSON.stringify(cryptoFastVault, null, 2) + "\n");

// --- 2. crypto{} shape, real (600000) iterations ---
const saltReal = makeSalt("crypto-real");
const ivReal = makeIv("crypto-real");
const realEnc = encrypt(PASSWORD, saltReal, ivReal, REAL_ITERATIONS, buildKeyringJson());
const cryptoRealVault = {
  id: "mm-synthetic-real",
  version: 3,
  crypto: {
    cipherText: realEnc.cipherText,
    cipher: "aes-256-gcm",
    iv: ivReal.toString("hex"),
    kdf: "pbkdf2",
    kdfparams: { prf: "hmac-sha256", dklen: 32, salt: saltReal.toString("hex"), c: REAL_ITERATIONS },
    mac: realEnc.mac,
    version: 3,
  },
};
writeFileSync(join(OUT_DIR, "test-vault-600k.json"), JSON.stringify(cryptoRealVault, null, 2) + "\n");

// --- 3. legacy data{} shape, fast (4000) iterations (WITH mac/tag) ---
const saltData = makeSalt("data-fast");
const ivData = makeIv("data-fast");
const dataEnc = encrypt(PASSWORD, saltData, ivData, FAST_ITERATIONS, buildKeyringJson());
const dataVault = {
  id: "mm-synthetic-data",
  version: 3,
  data: {
    data: dataEnc.cipherText,
    iv: ivData.toString("hex"),
    salt: saltData.toString("hex"),
    cipherlib: "crypto",
    ciphername: "aes-256-gcm",
    mac: dataEnc.mac,
    iterations: FAST_ITERATIONS,
    version: 3,
  },
};
writeFileSync(join(OUT_DIR, "test-vault-data.json"), JSON.stringify(dataVault, null, 2) + "\n");

// --- answers ---
const answers = {
  test_password: PASSWORD,
  test_mnemonic: MNEMONIC,
  expected_eth_address: eth.address,
  expected_private_key: eth.privateKey,
  fast_iterations: FAST_ITERATIONS,
  real_iterations: REAL_ITERATIONS,
  kdf_vector: {
    password: PASSWORD,
    salt: saltFast.toString("hex"),
    iterations: FAST_ITERATIONS,
    derived: fastEnc.derived,
  },
  note:
    "Synthetic MetaMask vault encrypted with the SAME scheme the plugin " +
    "implements (PBKDF2-HMAC-SHA256 + AES-256-GCM; the GCM auth tag is the " +
    "MAC/verification, NOT a separate SHA MAC like Keplr). The 600k fixture " +
    "uses MetaMask's real default iteration count (600000, ~150x Keplr's 4000) " +
    "and is verified once to prove the real KDF round-trips. The 4000 fixtures " +
    "keep the suite fast.",
};
writeFileSync(join(OUT_DIR, "test-answers.json"), JSON.stringify(answers, null, 2) + "\n");

console.log("Wrote tests/fixtures/metamask/{test-vault,test-vault-600k,test-vault-data,test-answers}.json");
console.log("eth address:", eth.address);
console.log("fast enc took:", process.hrtime.bigint() / BigInt(1e6), "ms (since start, incl. 600k)");
