// Metamask KDF, verification, and decryption chain (guide §6.4).
//
// MetaMask (via the `@metamask/obsidian` crypto) stores its vault under the
// LevelDB `KeyringController` record. The encrypted scheme is:
//
//   1. derived = PBKDF2-HMAC-SHA256(password, salt, iterations, dklen=32)
//   2. (cipher = AES-256-GCM)  the 16-byte GCM auth tag IS the MAC/verification.
//
// Unlike Keplr (which carries a *separate* SHA256 MAC and an AES-CTR chain that
// never fails on a wrong key), MetaMask's GCM cipher authenticates itself:
// a wrong password produces a wrong derived key, so the GCM tag does NOT
// validate and `decipher.final()` throws. That throw is the verification
// signal — it is caught and turned into `found: false`, so verify() is a
// pure fast path that never leaks an exception.
//
//   - verify():  derived = PBKDF2(...); aes256GcmDecrypt(derived, iv, cipher, tag)
//                -> { valid } ;  found = valid
//   - decrypt(): derived = PBKDF2(...); aes256GcmDecrypt(derived, iv, cipher, tag)
//                -> { plaintext } ;  JSON.parse(plaintext) -> keyring -> mnemonic
//
// Iteration count: real MetaMask uses 600000 (~150x Keplr's 4000). THIS is why
// candidate quality matters — each verify is ~150x a Keplr verify. The plugin
// honors whatever iteration count the vault carries (kdfparams.c / data.iterations),
// defaulting to 600000 when absent.
//
// Security invariants:
//   - No network access anywhere.
//   - verify() NEVER throws on a wrong password — it returns { found: false }.
//   - The derived key is zeroed in a finally block after each use.

import {
  aes256GcmDecrypt,
  pbkdf2Sha256,
} from "../../utils/crypto-helpers.js";
import type { MetaMaskCryptoParams } from "./vault-parser.js";

/** Real MetaMask default PBKDF2 iteration count (guide §6.4). */
export const METAMASK_DEFAULT_ITERATIONS = 600_000;

/** Derived key length: 32 bytes (AES-256-GCM key). */
export const METAMASK_KEY_LENGTH = 32;

/**
 * Derive the 32-byte key from the password, salt, and iteration count:
 * `PBKDF2-HMAC-SHA256(password, salt, iterations, 32)`. This is the only
 * expensive step the cracker runs per candidate — and it is ~150x slower than
 * Keplr's 4000-iteration derive, so the cracker must be given GOOD candidates.
 */
export function deriveKey(password: string, salt: Buffer, iterations: number): Buffer {
  return pbkdf2Sha256(password, salt, iterations, METAMASK_KEY_LENGTH);
}

/**
 * FAST-PATH verification. Recomputes the derived key and attempts an
 * AES-256-GCM decrypt; the GCM auth tag validating is the confirmation.
 *
 * MUST NOT throw on a wrong password — the GCM `final()` throws on a bad key,
 * which {@link aes256GcmDecrypt} catches and reports as `valid: false`. A wrong
 * password therefore yields `{ found: false }`, never an exception.
 */
export function verify(password: string, p: MetaMaskCryptoParams): boolean {
  const derived = deriveKey(password, p.salt, p.iterations);
  try {
    const { valid } = aes256GcmDecrypt(derived, p.iv, p.cipher, p.mac);
    return valid;
  } finally {
    // Zero the derived key immediately (it is the only sensitive intermediate).
    derived.fill(0);
  }
}

/**
 * FULL decryption. Recomputes the derived key and GCM-decrypts to the plaintext
 * vault payload (garbage on a wrong password). The derived key is zeroed in the
 * `finally`. Callers should gate on {@link verify}, but this is defensive: a
 * wrong password yields an empty plaintext rather than a throw.
 *
 * @returns the decrypted plaintext Buffer (empty on auth failure).
 */
export function decrypt(password: string, p: MetaMaskCryptoParams): Buffer {
  const derived = deriveKey(password, p.salt, p.iterations);
  try {
    return aes256GcmDecrypt(derived, p.iv, p.cipher, p.mac).plaintext;
  } finally {
    derived.fill(0);
  }
}
