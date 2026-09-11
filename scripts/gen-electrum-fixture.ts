// Synthetic Electrum modern-wallet fixture generator.
//
// Produces a clean modern Electrum JSON (`crypto` blob, type
// "pbkdf2_pbhmac_sha512", 1024 iterations) encrypted with the SAME scheme the
// plugin implements, so verify/decrypt round-trips offline. Also emits a
// `test-answers.json` with the known password, seed, xprv, derived addresses,
// and a PBKDF2-HMAC-SHA512 KDF vector.
//
// The plaintext the `crypto` block encrypts is a JSON keystore secret
// { mnemonic, seed, xprv } — matching what a real modern Electrum wallet stores.
//
// Run with:  npx tsx scripts/gen-electrum-fixture.ts

import { writeFileSync, mkdirSync } from "node:fs";
import { join, dirname } from "node:path";
import { fileURLToPath } from "node:url";
import { createHmac, createHash } from "node:crypto";
import {
  aes256CbcEncrypt,
  hmacSha256,
  pbkdf2Sha512,
} from "../src/utils/crypto-helpers.js";
import { mnemonicToSeedSync } from "bip39";
import { Slip10, Slip10Curve, stringToPath } from "@cosmjs/crypto";
import { secp256k1 } from "@noble/curves/secp256k1";
import { address as btcAddress, crypto as btcCrypto } from "bitcoinjs-lib";

const HERE = dirname(fileURLToPath(import.meta.url));
const OUT_DIR = join(HERE, "..", "tests", "fixtures", "electrum");
mkdirSync(OUT_DIR, { recursive: true });

// --- Fixed, deterministic inputs (stable fixture across runs) ---
const PASSWORD = "Electrum_T3st_2025";
const MNEMONIC =
  "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
const ITERATIONS = 1024;

// 16-byte salt + 16-byte IV derived deterministically from fixed labels, so the
// fixture is stable across runs.
function make16(label: string): Buffer {
  return createHmac("sha256", "electrum").update(label).digest().subarray(0, 16);
}
const salt = make16("electrum-salt");
const iv = make16("electrum-iv");

// --- BIP-39 seed + BIP-32 master xprv (mainnet 0x0488ADE4) ---
// The installed bs58/bs58check packages are non-standard in this environment
// (they cannot reproduce the canonical "xprv" prefix), so we encode base58check
// with an exact BigInt implementation to guarantee a valid xprv string.
const B58_ALPHABET =
  "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
function base58Encode(buf: Buffer): string {
  let zeros = 0;
  while (zeros < buf.length && buf[zeros] === 0) zeros++;
  let n = BigInt(0);
  for (let i = zeros; i < buf.length; i++) {
    n = n * BigInt(256) + BigInt(buf[i]!);
  }
  let out = "";
  while (n > 0n) {
    const r = n % 58n;
    n = n / 58n;
    out = B58_ALPHABET[Number(r)] + out;
  }
  for (let i = 0; i < zeros; i++) out = "1" + out;
  return out;
}
function base58Check(payload: Buffer): string {
  const checksum = doubleSha256(payload).subarray(0, 4);
  return base58Encode(Buffer.concat([payload, checksum]));
}
// double-SHA256 checksum (independent of the broken bs58 packages).
function doubleSha256(data: Buffer): Buffer {
  const h1 = createHash("sha256").update(data).digest();
  return createHash("sha256").update(h1).digest();
}
const seed = mnemonicToSeedSync(MNEMONIC, "");
function masterXprv(seedBuf: Buffer): string {
  const i = createHmac("sha512", "Bitcoin seed").update(seedBuf).digest();
  const masterKey = i.subarray(0, 32);
  const chainCode = i.subarray(32, 64);
  // BIP32 serialization (78 bytes): version(4) depth(1) parentFP(4) childNum(4)
  // chainCode(32) [0x00 | key(32)]. depth is a single byte.
  const payload = Buffer.concat([
    Buffer.from([0x04, 0x88, 0xad, 0xe4]), // version (mainnet xprv)
    Buffer.from([0x00]), // depth (1 byte)
    Buffer.from([0x00, 0x00, 0x00, 0x00]), // parent fingerprint
    Buffer.from([0x00, 0x00, 0x00, 0x00]), // child number
    chainCode,
    Buffer.from([0x00]), // private-key prefix
    masterKey,
  ]);
  return base58Check(payload);
}
const xprv = masterXprv(seed);

// --- Address derivation (SAME chain as src/plugins/electrum/plugin.ts) ---
function deriveBtcAddresses(mnemonic: string): { chain: string; address: string }[] {
  const out: { chain: string; address: string }[] = [];
  try {
    const s = mnemonicToSeedSync(mnemonic, "");
    const priv = Slip10.derivePath(
      Slip10Curve.Secp256k1,
      s,
      stringToPath("m/44'/0'/0'/0/0")
    ).privkey;
    const pubkey = secp256k1.getPublicKey(priv, true);
    const hash160 = btcCrypto.hash160(Buffer.from(pubkey));
    out.push({ chain: "bitcoin", address: btcAddress.toBase58Check(hash160, 0x00) });
    out.push({ chain: "bitcoin-segwit", address: btcAddress.toBech32(hash160, 0, "bc") });
  } catch {
    /* derivation failure -> no addresses */
  }
  return out;
}
const addresses = deriveBtcAddresses(MNEMONIC);
const legacy = addresses.find((a) => a.chain === "bitcoin")?.address ?? "";
const segwit = addresses.find((a) => a.chain === "bitcoin-segwit")?.address ?? "";

// --- The modern `crypto` scheme: PBKDF2-HMAC-SHA512 + AES-256-CBC + HMAC-SHA256 ---
// The `crypto.c` block encrypts a JSON keystore secret { mnemonic, seed, xprv }.
const secretPayload = JSON.stringify({
  mnemonic: MNEMONIC,
  seed: seed.toString("hex"),
  xprv,
});
const derivedKey = pbkdf2Sha512(PASSWORD, salt, ITERATIONS, 64);
const aesKey = derivedKey.subarray(0, 32);
const macKey = derivedKey.subarray(32, 64);
const cipher = aes256CbcEncrypt(aesKey, iv, Buffer.from(secretPayload, "utf8"));
const mac = hmacSha256(macKey, cipher);

// --- The synthetic modern Electrum wallet JSON ---
const wallet = {
  wallet_type: "standard",
  keystore: { type: "bip32", seed_encrypted: true },
  crypto: {
    iterations: ITERATIONS,
    salt: salt.toString("hex"),
    type: "pbkdf2_pbhmac_sha512",
    c: cipher.toString("hex"),
    iv: iv.toString("hex"),
    mac: mac.toString("hex"),
  },
};

writeFileSync(join(OUT_DIR, "test-wallet.json"), JSON.stringify(wallet, null, 2) + "\n", "utf8");

const answers = {
  test_password: PASSWORD,
  test_mnemonic: MNEMONIC,
  test_seed: seed.toString("hex"),
  test_xprv: xprv,
  expected_legacy_address: legacy,
  expected_segwit_address: segwit,
  // KDF cross-check vector: the full 64-byte derived key.
  kdf_vector: {
    password: PASSWORD,
    salt: salt.toString("hex"),
    iterations: ITERATIONS,
    derived: derivedKey.toString("hex"),
    aes_key: aesKey.toString("hex"),
    mac: mac.toString("hex"),
  },
  note:
    "Synthetic modern Electrum wallet (crypto blob, pbkdf2_pbhmac_sha512, 1024 " +
    "iterations) encrypted with the SAME scheme the plugin implements, so " +
    "verify/decrypt round-trips offline. Older Electrum schemes (encseed / " +
    "xprv_encrypted) are detected but deferred to the hashcat -m 16600 fast-path.",
};

writeFileSync(join(OUT_DIR, "test-answers.json"), JSON.stringify(answers, null, 2) + "\n", "utf8");

console.log("Wrote tests/fixtures/electrum/test-wallet.json");
console.log("Wrote tests/fixtures/electrum/test-answers.json");
console.log("legacy :", legacy);
console.log("segwit :", segwit);
console.log("xprv   :", xprv.slice(0, 20) + "...");
