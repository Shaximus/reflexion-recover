// BIP-38 KDF, verification, and decryption chain.
//
// IMPLEMENTS THE DEPLOYED BIP-38 (bitcoin/bips, status: Deployed), validated
// against the spec's reference test vectors — see the README and the test.
//
// Encryption (non-EC-multiplied, passphrase-protected):
//
//   1. addresshash = SHA256(SHA256(bitcoin_address))[0..3]         (4 bytes)
//   2. derived     = scrypt(passphrase, addresshash, N, r, p, len=64)
//      derivedhalf1 = derived[0:32];  derivedhalf2 = derived[32:64]
//   3. block1 = privkey[0:16]  XOR derivedhalf1[0:16]
//      block2 = privkey[16:32] XOR derivedhalf1[16:32]
//   4. encryptedhalf1 = AES-256(derivedhalf2, block1)   (single 16-byte block)
//      encryptedhalf2 = AES-256(derivedhalf2, block2)
//   5. 6P = Base58Check( 0x01 0x42 | flagbyte | addresshash | encryptedhalf1 | encryptedhalf2 )
//
// Decryption is the inverse. Verification re-derives the Bitcoin address from
// the decrypted private key and checks its addresshash matches the stored one.
//
// AES note: BIP-38 uses the "simple form of AES ... without IV or block
// chaining" on a single 16-byte block. A single CBC block with a zero IV and
// padding disabled is byte-identical to AES-ECB on that block, so we use
// `aes-256-cbc` + zero-IV + no-padding (the same primitive the crypto-helpers
// expose), which avoids the flaky `aes-256-ecb` IV handling in Node.
//
// SLOWNESS: scrypt with N=16384, r=8, p=8 is the real parameter and costs
// ~0.3-1s per attempt. N is parameterized here so tests can use a low N
// (e.g. 1024) to round-trip in milliseconds; the DEFAULT_SCRYPT below is the
// real BIP-38 (N=16384). hashcat `-m 11700` (raw scrypt) is the GPU fast-path
// for this KDF; full BIP-38 additionally needs the AES + addresshash check
// (a custom mode, since 11700 is raw scrypt only).
//
// Security invariants: no network access anywhere. verify() NEVER throws on a
// wrong password — it returns { found: false }. Intermediate key material is
// zeroed in a finally block.

import {
  createCipheriv,
  createDecipheriv,
  scryptSync,
} from "node:crypto";
import { secp256k1 } from "@noble/curves/secp256k1";
import { crypto as bsvCrypto } from "bitcoinjs-lib";
import { base58CheckEncode, doubleSha256 } from "../../utils/base58.js";
import type { ParsedBip38 } from "./key-parser.js";

/** Real BIP-38 scrypt cost parameters. */
export const BIP38_SCRYPT_N = 16384;
export const BIP38_SCRYPT_R = 8;
export const BIP38_SCRYPT_P = 8;
export const BIP38_KEY_LENGTH = 64;

/** The real (default) scrypt parameters — slow (~0.3-1s/attempt). */
export const DEFAULT_SCRYPT = { N: BIP38_SCRYPT_N, r: BIP38_SCRYPT_R, p: BIP38_SCRYPT_P } as const;

/** scrypt cost parameters for the BIP-38 KDF. `N` is the tunable one. */
export interface ScryptParams {
  N: number;
  r: number;
  p: number;
}

const ZERO_IV = Buffer.alloc(16, 0x00);

/**
 * Derive the 64-byte scrypt key from a passphrase and the addresshash salt.
 * `scrypt(passphrase, addresshash, N, r, p, len=64)`.
 */
export function deriveKey(password: string, salt: Buffer, params: ScryptParams): Buffer {
  return scryptSync(password, salt, BIP38_KEY_LENGTH, {
    N: params.N,
    r: params.r,
    p: params.p,
  });
}

/** AES-256 decrypt a single 16-byte block (== ECB for one block). */
function aesBlockDecrypt(key: Buffer, block: Buffer): Buffer {
  const decipher = createDecipheriv("aes-256-cbc", key, ZERO_IV);
  decipher.setAutoPadding(false);
  return Buffer.concat([decipher.update(block), decipher.final()]);
}

/** AES-256 encrypt a single 16-byte block (== ECB for one block). */
function aesBlockEncrypt(key: Buffer, block: Buffer): Buffer {
  const cipher = createCipheriv("aes-256-cbc", key, ZERO_IV);
  cipher.setAutoPadding(false);
  return Buffer.concat([cipher.update(block), cipher.final()]);
}

/** Derive a legacy P2PKH Bitcoin address from a private key, offline. */
export function deriveBitcoinAddress(privKey: Buffer, compressed: boolean): string | null {
  try {
    // fromPrivateKey throws for a zero / out-of-range key -> caught below.
    const point = secp256k1.ProjectivePoint.fromPrivateKey(privKey);
    const pubkey = Buffer.from(
      compressed ? point.toRawBytes(true) : point.toRawBytes(false)
    );
    const hash160 = bsvCrypto.hash160(pubkey); // RIPEMD160(SHA256(pubkey))
    // P2PKH version byte is 0x00.
    return base58CheckEncode(Buffer.concat([Buffer.from([0x00]), hash160]));
  } catch {
    return null;
  }
}

/**
 * Decrypt a BIP-38 key: recover the 32-byte private key from the passphrase.
 *
 *   derived      = scrypt(passphrase, addresshash, N, r, p, 64)
 *   dh1 = derived[0:32];  dh2 = derived[32:64]
 *   privkey[0:16]  = AES-decrypt(dh2, encryptedhalf1)  XOR dh1[0:16]
 *   privkey[16:32] = AES-decrypt(dh2, encryptedhalf2)  XOR dh1[16:32]
 *
 * Defensive: a wrong password yields a 32-byte garbage key (never throws).
 * The caller must run {@link verify} before trusting the result. Intermediate
 * key material is zeroed in a finally block.
 */
export function decryptBip38(
  password: string,
  parsed: ParsedBip38,
  params: ScryptParams
): Buffer {
  let derived: Buffer = Buffer.alloc(0);
  let decryptedKey: Buffer = Buffer.alloc(32);
  try {
    derived = deriveKey(password, parsed.addressHash, params);
    const dh1 = derived.subarray(0, 32);
    const dh2 = derived.subarray(32, 64);

    const e1 = parsed.encryptedKey.subarray(0, 16);
    const e2 = parsed.encryptedKey.subarray(16, 32);
    const d1 = aesBlockDecrypt(dh2, e1);
    const d2 = aesBlockDecrypt(dh2, e2);

    for (let i = 0; i < 16; i++) {
      decryptedKey[i] = (d1[i] ?? 0) ^ (dh1[i] ?? 0);
      decryptedKey[16 + i] = (d2[i] ?? 0) ^ (dh1[16 + i] ?? 0);
    }
    return decryptedKey;
  } finally {
    // Zero the derived key (dh1/dh2 are views into it). decryptedKey is the
    // intended return value and is copied by the caller's use; not zeroed here.
    derived.fill(0);
  }
}

/**
 * FAST-PATH verification for BIP-38: derive the private key, re-derive the
 * Bitcoin address (honoring the compression flag), and check that its
 * addresshash matches the one stored in the `6P` string. This is the check
 * that proves a passphrase is correct.
 *
 * Inherently slow for real BIP-38 (scrypt N=16384) — there is no cheaper
 * check because the addresshash is derived from the decrypted key. NEVER
 * throws on a wrong password; returns false on any mismatch or crypto error.
 */
export function verifyBip38(
  password: string,
  parsed: ParsedBip38,
  params: ScryptParams
): boolean {
  try {
    // EC-multiplied keys are not decryptable from the passphrase alone.
    if (parsed.ecMultiply) return false;
    const privKey = decryptBip38(password, parsed, params);
    const address = deriveBitcoinAddress(privKey, parsed.compressed);
    if (!address) return false;
    const computedHash = doubleSha256(Buffer.from(address, "utf8")).subarray(0, 4);
    return computedHash.equals(parsed.addressHash);
  } catch {
    return false;
  }
}

/**
 * Encrypt a 32-byte private key into a BIP-38 `6P...` string. This is the
 * inverse of {@link decryptBip38} and is used by tests (and by callers that
 * need to generate synthetic fixtures) to build a well-formed key with a
 * chosen scrypt cost. `params.N` may be low (e.g. 1024) for fast tests; the
 * real BIP-38 uses N=16384.
 */
export function encryptBip38(
  password: string,
  privKey: Buffer,
  params: ScryptParams
): { string: string; address: string; addressHash: Buffer } {
  if (privKey.length !== 32) {
    throw new Error("encryptBip38: privKey must be 32 bytes");
  }
  const address = deriveBitcoinAddress(privKey, false);
  if (!address) {
    throw new Error("encryptBip38: could not derive an address from privKey");
  }
  const addressHash = doubleSha256(Buffer.from(address, "utf8")).subarray(0, 4);

  let derived: Buffer = Buffer.alloc(0);
  try {
    derived = deriveKey(password, addressHash, params);
    const dh1 = derived.subarray(0, 32);
    const dh2 = derived.subarray(32, 64);

    const block1 = Buffer.alloc(16);
    const block2 = Buffer.alloc(16);
    for (let i = 0; i < 16; i++) {
      block1[i] = (privKey[i] ?? 0) ^ (dh1[i] ?? 0);
      block2[i] = (privKey[16 + i] ?? 0) ^ (dh1[16 + i] ?? 0);
    }
    const e1 = aesBlockEncrypt(dh2, block1);
    const e2 = aesBlockEncrypt(dh2, block2);

    // version 0x01 0x42 (non-EC), flagbyte 0xC0 (no compression).
    const payload = Buffer.concat([
      Buffer.from([0x01, 0x42, 0xc0]),
      addressHash,
      e1,
      e2,
    ]);
    return { string: base58CheckEncode(payload), address, addressHash };
  } finally {
    derived.fill(0);
  }
}
