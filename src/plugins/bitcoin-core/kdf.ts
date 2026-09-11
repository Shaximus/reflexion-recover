// Bitcoin Core wallet.dat KDF, verification, and decryption chain.
//
// Implements the guide §6.2 scheme for a Bitcoin Core `wallet.dat` `mkey`
// (master-key) record. Because the exact storage/IV varies across Bitcoin Core
// versions, this module pins the scheme our synthetic fixtures use and
// documents the variance in the README. The GPU fast-path is hashcat `-m 11300`
// (Bitcoin/Litecoin wallet.dat); the native `verify()` below reproduces the same
// result deterministically.
//
//   mkey record fields (modern 2020+ JSON-in-DB layout):
//     strEncryptSetting   = "AES_256"
//     nDeriveIterations   = 25000 .. 100000   (PBKDF2 iteration count)
//     strEncryptionSalt   = hex salt used to derive the master-key cipher
//     strEncryptionKey    = hex ciphertext of the 32-byte master key
//     strMasterkeySalt    = hex salt used for the checksum
//     strMasterkeyChecksum= hex checksum (fast-path verification vector)
//
//   KDF (guide §6.2):
//     derivedKey = PBKDF2-HMAC-SHA512(password, strEncryptionSalt, nDeriveIterations, 32)
//     checksum   = PBKDF2-HMAC-SHA512(password, strMasterkeySalt,  nDeriveIterations, 32)
//
//   Fast-path verify (cheap, one PBKDF2, no AES):
//     found = constantTimeEqual(checksum, strMasterkeyChecksum)
//
//   Full decrypt:
//     masterKey = AES-256-CBC-Decrypt(derivedKey, IV, strEncryptionKey)   // 32 bytes
//
// Security invariants (guide §8.3): no network access anywhere. `verify()`
// NEVER throws on a wrong password — it returns false. Decrypted intermediate
// key material (derivedKey, masterKey) is zeroed in a finally block.

import {
  aes256CbcDecrypt,
  constantTimeEqual,
  pbkdf2Sha512,
} from "../../utils/crypto-helpers.js";

/** PBKDF2-HMAC-SHA512 output length for the master-key cipher. */
export const BITCOIN_CORE_KEY_LENGTH = 32;

/** The classic IV used by many Bitcoin Core wallet.dat records. */
export const ZERO_IV = Buffer.alloc(16, 0x00);

/**
 * The parsed `mkey` record, normalized to Buffers the KDF chain consumes
 * directly. `raw` holds the original JSON for reference (non-sensitive).
 */
export interface MkeyRecord {
  /** Encryption setting, normally "AES_256". */
  strEncryptSetting: string;
  /** PBKDF2 iteration count. */
  nDeriveIterations: number;
  /** Salt used to derive the master-key cipher key (hex-decoded). */
  encryptionSalt: Buffer;
  /** Ciphertext of the master key (hex-decoded). */
  encryptionKey: Buffer;
  /** Salt used to derive the checksum (hex-decoded). */
  masterKeySalt: Buffer;
  /** Stored checksum of the master key (hex-decoded). */
  masterKeyChecksum: Buffer;
  /** The original parsed JSON, for reference (non-sensitive structural data). */
  raw: Record<string, unknown>;
}

/**
 * A parsed `ckey` record: an individual key encrypted with the master key.
 * The recovered master key is used to AES-256-CBC-decrypt `encryptedKey`.
 */
export interface CkeyRecord {
  /** Ciphertext of the private key (hex-decoded). */
  encryptedKey: Buffer;
  /** IV for the ckey cipher (hex-decoded; the classic scheme uses 16×0x00). */
  iv: Buffer;
  /** Encryption setting, normally "AES_256". */
  strEncryptSetting: string;
  /** The original parsed JSON, for reference. */
  raw: Record<string, unknown>;
}

/**
 * Derive the 32-byte cipher key from the password, salt, and iteration count.
 * `derivedKey = PBKDF2-HMAC-SHA512(password, salt, iterations, 32)`.
 */
export function deriveKey(
  password: string,
  salt: Buffer,
  iterations: number
): Buffer {
  return pbkdf2Sha512(password, salt, iterations, BITCOIN_CORE_KEY_LENGTH);
}

/**
 * Derive the verification checksum: the same KDF applied over the
 * `strMasterkeySalt`. This is the cheap fast-path vector Bitcoin Core stores.
 */
export function deriveChecksum(
  password: string,
  salt: Buffer,
  iterations: number
): Buffer {
  return pbkdf2Sha512(password, salt, iterations, BITCOIN_CORE_KEY_LENGTH);
}

/** Zero a buffer in place. */
function zero(buffer: Buffer): void {
  buffer.fill(0);
}

/**
 * FAST-PATH verification. Recomputes the checksum from the password and the
 * master-key salt and compares it to the stored checksum with constant-time
 * equality. Returns false (never throws) on any mismatch or crypto error.
 */
export function verify(password: string, mkey: MkeyRecord): boolean {
  try {
    const checksum = deriveChecksum(password, mkey.masterKeySalt, mkey.nDeriveIterations);
    return constantTimeEqual(checksum, mkey.masterKeyChecksum);
  } catch {
    return false;
  }
}

/**
 * FULL decryption of the master key. Runs the PBKDF2-HMAC-SHA512 KDF and
 * AES-256-CBC-decrypts the `strEncryptionKey` to recover the 32-byte master
 * key. Defensive: on a wrong password the PKCS#7 padding check throws, so we
 * catch it and return an empty buffer (never a throw) — callers gate on the
 * result length.
 */
export function decryptMasterKey(
  password: string,
  mkey: MkeyRecord,
  iv: Buffer = ZERO_IV
): Buffer {
  let derivedKey: Buffer = Buffer.alloc(0);
  try {
    derivedKey = deriveKey(password, mkey.encryptionSalt, mkey.nDeriveIterations);
    return aes256CbcDecrypt(derivedKey, iv, mkey.encryptionKey);
  } catch {
    // Wrong password -> bad padding; return empty so decrypt() is defensive.
    return Buffer.alloc(0);
  } finally {
    zero(derivedKey);
  }
}

/**
 * Decrypt a `ckey` record with the recovered master key. The private key is
 * AES-256-CBC-decrypted with the master key and the per-ckey IV. Defensive:
 * on a bad key the padding check throws, so we catch it and return an empty
 * buffer rather than throwing. The returned buffer is the intended output and
 * is not zeroed.
 */
export function decryptPrivateKey(
  masterKey: Buffer,
  ckey: CkeyRecord,
  iv: Buffer = ZERO_IV
): Buffer {
  try {
    return aes256CbcDecrypt(masterKey, iv, ckey.encryptedKey);
  } catch {
    return Buffer.alloc(0);
  }
}
