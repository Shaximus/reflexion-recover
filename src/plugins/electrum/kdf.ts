// Electrum KDF, verification, and decryption chain (guide §6.3).
//
// This module FULLY implements the MODERN scheme (Electrum 4.0+) and documents
// the older schemes (pre-2.8 `encseed`, 2.8–3.x `keystore.xprv_encrypted`) so a
// caller can be told which a given wallet is. The older schemes share the same
// AES-256-CBC + PBKDF2 core but differ in the KDF hash / MAC details; they are
// covered by the hashcat GPU fast-path (`-m 16600`) and are only *detected* by
// this plugin (verify/decrypt for them is deferred, see the README).
//
// MODERN scheme (`crypto` blob, type "pbkdf2_pbhmac_sha512"):
//
//   1. derived  = PBKDF2-HMAC-SHA512(password, salt, iterations, dklen=64)   (64 bytes)
//   2. aesKey   = derived[0:32]
//   3. macKey   = derived[32:64]
//   4. FAST-PATH verify:  mac = HMAC-SHA256(macKey, ciphertext)  == stored mac
//   5. FULL decrypt:      plaintext = AES-256-CBC-decrypt(aesKey, iv, ciphertext)
//
// The MAC is computed over the CIPHERTEXT, not the plaintext, so verify() is a
// pure fast-path check that never touches the AES decryption. The stored `mac`
// is a 32-byte HMAC-SHA256 digest.
//
// GPU fast-path: hashcat `-m 16600` (Electrum Wallet). Salt-Type 1 is this exact
// modern scheme (see the README). The older schemes map to Salt-Types 2–5.
//
// Security invariants:
//   - No network access anywhere.
//   - verify() NEVER throws on a wrong password — it returns false.
//   - The derived key is zeroed after use in decrypt().

import {
  aes256CbcDecrypt,
  constantTimeEqual,
  hmacSha256,
  pbkdf2Sha512,
} from "../../utils/crypto-helpers.js";

/** Derived key length for the modern scheme: 64 bytes (32 AES + 32 MAC key). */
export const ELECTUM_DERIVED_KEY_LENGTH = 64;

/** The modern KDF type marker stored in the wallet JSON. */
export const MODERN_KDF_TYPE = "pbkdf2_pbhmac_sha512";

/** The KDF / MAC / cipher config extracted from a modern `crypto` blob. */
export interface ElectrumCryptoParams {
  /** PBKDF2 iteration count (modern: 1024). */
  iterations: number;
  /** PBKDF2 salt (16 bytes). */
  salt: Buffer;
  /** AES-256-CBC ciphertext of the keystore secret (the `c` field). */
  cipher: Buffer;
  /** AES-256-CBC IV (16 bytes). */
  iv: Buffer;
  /** Stored MAC (32 bytes) over the ciphertext. */
  mac: Buffer;
}

/**
 * Derive the 64-byte key from the password, salt, and iteration count:
 * `PBKDF2-HMAC-SHA512(password, salt, iterations, dklen=64)`. This is the only
 * expensive step the cracker runs per candidate.
 */
export function deriveKey(password: string, salt: Buffer, iterations: number): Buffer {
  return pbkdf2Sha512(password, salt, iterations, ELECTUM_DERIVED_KEY_LENGTH);
}

/**
 * Compute the modern verification MAC: `HMAC-SHA256(derived[32:64], ciphertext)`.
 * Returns a 32-byte digest. The MAC is over the ciphertext, so it needs no AES
 * decryption and is the fast-path check the cracker calls millions of times.
 */
export function computeMac(
  password: string,
  salt: Buffer,
  iterations: number,
  cipher: Buffer
): Buffer {
  const derived = deriveKey(password, salt, iterations);
  const macKey = derived.subarray(32, 64);
  return hmacSha256(macKey, cipher);
}

/**
 * FAST-PATH verification. Recomputes the MAC and compares it to the stored MAC
 * with constant-time equality. MUST NOT throw on a wrong password — any crypto
 * failure yields false.
 */
export function verify(password: string, p: ElectrumCryptoParams): boolean {
  try {
    const mac = computeMac(password, p.salt, p.iterations, p.cipher);
    return constantTimeEqual(mac, p.mac);
  } catch {
    return false;
  }
}

/**
 * FULL decryption. AES-256-CBC-decrypt(derived[0:32], iv, cipher) -> plaintext.
 * The derived key is zeroed in a finally block. A wrong password yields garbage
 * bytes (AES-CBC never fails on length); callers parse the result and treat
 * unparseable output as "not found".
 */
export function decrypt(password: string, p: ElectrumCryptoParams): Buffer {
  const derived = deriveKey(password, p.salt, p.iterations);
  try {
    const aesKey = derived.subarray(0, 32);
    return aes256CbcDecrypt(aesKey, p.iv, p.cipher);
  } finally {
    // `derived` is the parent buffer; zeroing it also zeros the aesKey view.
    derived.fill(0);
  }
}

// ---------------------------------------------------------------------------
// Older schemes (documented; hashcat -m 16600 covers these). NOT implemented
// for verify/decrypt — detected by wallet-parser, deferred to the GPU fast-path.
// ---------------------------------------------------------------------------
//
// PRE-2.8 ("encseed" / "hmac_seed"):
//   derived  = PBKDF2-HMAC-SHA512(password, seed_version-salt, 135000, 58)
//   encseed  = AES-256-CBC(derived[0:32], zero-iv, seed)
//   hmac_seed= HMAC-SHA512(derived[32:64], encseed)
//   (hashcat -m 16600 Salt-Type 2, seed_version 1)
//
// 2.8–3.x ("keystore.xprv_encrypted"):
//   derived  = PBKDF2-HMAC-SHA512(password, crypto.salt, crypto.iterations, 64)
//   xprv     = AES-256-CBC(derived[0:32], crypto.iv, crypto.cipher)
//   mac      = HMAC-SHA512(derived[32:64], xprv_cipher)
//   (hashcat -m 16600 Salt-Type 3/4)
//
// MODERN 4.0+ ("crypto", type pbkdf2_pbhmac_sha512): implemented above.
//   (hashcat -m 16600 Salt-Type 1)
