// Synthetic Bitcoin Core wallet.dat fixture generator.
//
// Produces a clean JSON `mkey` record (+ one `ckey`) encrypted with the SAME
// scheme the plugin implements, so verify/decrypt round-trips offline. Also
// emits a `test-answers.json` with the known password, master key, private key,
// derived addresses, and a PBKDF2-HMAC-SHA512 KDF vector.
//
// Run with:  npx tsx scripts/gen-bitcoin-core-fixture.ts

import { writeFileSync, mkdirSync } from "node:fs";
import { join, dirname } from "node:path";
import { fileURLToPath } from "node:url";
import {
  aes256CbcEncrypt,
  pbkdf2Sha512,
  sha256,
} from "../src/utils/crypto-helpers.js";

// bitcoinjs + noble for address derivation (same path the plugin uses).
import {
  address as bsvAddress,
  crypto as bsvCrypto,
  networks as bsvNetworks,
} from "bitcoinjs-lib";
import { secp256k1 } from "@noble/curves/secp256k1";

const HERE = dirname(fileURLToPath(import.meta.url));
const OUT_DIR = join(HERE, "..", "tests", "fixtures", "bitcoin-core");
mkdirSync(OUT_DIR, { recursive: true });

const ZERO_IV = Buffer.alloc(16, 0x00);
const ITERATIONS = 25000;
const PASSWORD = "BitcoinCore_Wallet_2020";

// Deterministic, fixed inputs so the fixture is stable across runs.
// `sha256` is typed to return `Buffer | string`; we always call it without the
// hex flag so it returns a Buffer, and cast to resolve the union.
const masterKey = sha256(Buffer.from("bitcoin-core-master-key")) as Buffer;
const encryptionSalt = (sha256(Buffer.from("enc-salt")) as Buffer).subarray(0, 16);
const masterKeySalt = (sha256(Buffer.from("masterkey-salt")) as Buffer).subarray(0, 16);
// A valid secp256k1 private key (32 bytes, in range with overwhelming probability).
const privKey = sha256(Buffer.from("bitcoin-core-private-key")) as Buffer;

// --- KDF + AES-256-CBC (guide §6.2), identical to src/plugins/bitcoin-core/kdf.ts ---
const derivedKey = pbkdf2Sha512(PASSWORD, encryptionSalt, ITERATIONS, 32);
const encryptionKey = aes256CbcEncrypt(derivedKey, ZERO_IV, masterKey);
const checksum = pbkdf2Sha512(PASSWORD, masterKeySalt, ITERATIONS, 32);

// The ckey private key is encrypted with the recovered master key.
const ckeyEncryptionKey = aes256CbcEncrypt(masterKey, ZERO_IV, privKey);
const ckeyIV = ZERO_IV;

// --- Address derivation (same as plugin.ts) ---
function deriveAddresses(pk: Buffer): { legacy: string; segwit: string } {
  const point = secp256k1.ProjectivePoint.fromPrivateKey(pk);
  const pubkey = Buffer.from(point.toRawBytes(true));
  const hash160 = bsvCrypto.hash160(pubkey);
  return {
    legacy: bsvAddress.toBase58Check(hash160, bsvNetworks.bitcoin.pubKeyHash),
    segwit: bsvAddress.toBech32(hash160, 0, bsvNetworks.bitcoin.bech32),
  };
}
const addresses = deriveAddresses(privKey);

// --- The synthetic wallet (JSON mkey record + one ckey) ---
const wallet = {
  strEncryptSetting: "AES_256",
  nDeriveIterations: ITERATIONS,
  strEncryptionSalt: encryptionSalt.toString("hex"),
  strEncryptionKey: encryptionKey.toString("hex"),
  strMasterkeySalt: masterKeySalt.toString("hex"),
  strMasterkeyChecksum: checksum.toString("hex"),
  ckey: {
    strEncryptSetting: "AES_256",
    strEncryptionKey: ckeyEncryptionKey.toString("hex"),
    strEncryptionIV: ckeyIV.toString("hex"),
  },
};

writeFileSync(join(OUT_DIR, "wallet-mkey.json"), JSON.stringify(wallet, null, 2) + "\n", "utf8");

const answers = {
  test_password: PASSWORD,
  test_master_key: masterKey.toString("hex"),
  test_private_key: privKey.toString("hex"),
  expected_legacy_address: addresses.legacy,
  expected_segwit_address: addresses.segwit,
  kdf_vector: {
    password: PASSWORD,
    salt: encryptionSalt.toString("hex"),
    iterations: ITERATIONS,
    derived: derivedKey.toString("hex"),
  },
  note:
    "Synthetic Bitcoin Core wallet.dat mkey record encrypted with the same " +
    "PBKDF2-HMAC-SHA512 + AES-256-CBC scheme the plugin implements, so " +
    "verify/decrypt round-trips offline. BerkeleyDB/SQLite paths are " +
    "best-effort; the JSON mkey is the tested surface.",
};

writeFileSync(join(OUT_DIR, "test-answers.json"), JSON.stringify(answers, null, 2) + "\n", "utf8");

console.log("Wrote tests/fixtures/bitcoin-core/wallet-mkey.json");
console.log("Wrote tests/fixtures/bitcoin-core/test-answers.json");
console.log("legacy :", addresses.legacy);
console.log("segwit :", addresses.segwit);
