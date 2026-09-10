// Keplr KDF, verification, and decryption chain.
//
// Exact chain (verified against /home/shax/Desktop/keplr_carved/decrypt_vault.js
// and confirmed to decrypt to the oracle mnemonic
// "fortune balcony kiss bottom dream obey repair legal actress hurdle offer dry"):
//
//   1. derived        = PBKDF2-HMAC-SHA256(password, userPasswordSalt, 4000, 32)
//   2. mac (fast path)= SHA256( derived[16..32] || passwordCipher[16..32] )
//                       compare mac to userPasswordMac with constant-time equality
//   3. masterPassword = AES-256-CTR-decrypt(derived,        userPasswordSalt, passwordCipher)
//   4. aesCounter     = AES-256-CTR-decrypt(masterPassword,  aesCounterSalt,   aesCounterCipher)
//   5. sensitive      = AES-256-CTR-decrypt(masterPassword,  aesCounter,       sensitiveCipher)
//   6. JSON.parse(sensitive) -> { mnemonic, masterSeedText, ... }
//
// Security invariants:
//   - No network access anywhere.
//   - verify() NEVER throws on a wrong password — it returns { found: false }.
//   - Decrypted intermediate key material is zeroed in a finally block.

import {
  aes256CtrDecrypt,
  constantTimeEqual,
  pbkdf2Sha256,
  sha256,
} from "../../utils/crypto-helpers.js";
import type { KeplrVaultParams } from "./vault-parser.js";

/** Keplr uses 4000 PBKDF2 iterations, producing a 32-byte key. */
export const KEPLR_PBKDF2_ITERATIONS = 4000;
export const KEPLR_KEY_LENGTH = 32;

/**
 * Derive the 32-byte key from the password and the user password salt.
 * This is the only expensive step the cracker must run per candidate.
 */
export function deriveKey(password: string, userPasswordSalt: Buffer): Buffer {
  return pbkdf2Sha256(password, userPasswordSalt, KEPLR_PBKDF2_ITERATIONS, KEPLR_KEY_LENGTH);
}

/**
 * Compute the Keplr verification MAC from the derived key and the password
 * ciphertext: `SHA256( derived[16..32] || passwordCipher[16..32] )`.
 *
 * `derived[16..32]` is the second half of the 32-byte key.
 * `passwordCipher[16..32]` is the second half of the 32-byte ciphertext.
 */
export function computeMac(derived: Buffer, passwordCipher: Buffer): Buffer {
  const halfDerived = derived.subarray(16);
  const halfCipher = passwordCipher.subarray(Math.floor(passwordCipher.length / 2));
  const mac = sha256(Buffer.concat([halfDerived, halfCipher]));
  // `sha256` is typed to return `Buffer | string`; normalize to a Buffer.
  return typeof mac === "string" ? Buffer.from(mac, "hex") : mac;
}

/**
 * FAST-PATH verification. Returns true iff the candidate password reproduces
 * the stored `userPasswordMac`. Never throws — any crypto failure yields false.
 */
export function verifyMac(password: string, vault: KeplrVaultParams): boolean {
  try {
    const derived = deriveKey(password, vault.userPasswordSalt);
    const mac = computeMac(derived, vault.passwordCipher);
    return constantTimeEqual(mac, vault.userPasswordMac);
  } catch {
    return false;
  }
}

/** Zero a buffer in place. */
function zero(buffer: Buffer): void {
  buffer.fill(0);
}

/**
 * The result of a full decryption. The `sensitive` object is the parsed JSON
 * payload (contains `mnemonic`, `masterSeedText`, ...). Intermediate key
 * material is zeroed before this returns.
 */
export interface KeplrDecrypted {
  /** Parsed sensitive payload. `mnemonic` / `masterSeedText` may be null. */
  sensitive: Record<string, unknown>;
  /** Convenience extraction of the BIP-39 mnemonic, or null if absent/invalid. */
  mnemonic: string | null;
  /** Convenience extraction of the master seed text, or null if absent/invalid. */
  masterSeedText: string | null;
}

/** Parse the decrypted sensitive buffer as JSON. Returns {} on failure. */
function parseSensitivePayload(buffer: Buffer): Record<string, unknown> {
  const text = buffer.toString("utf8");
  try {
    const parsed: unknown = JSON.parse(text);
    return parsed && typeof parsed === "object" && !Array.isArray(parsed)
      ? (parsed as Record<string, unknown>)
      : {};
  } catch {
    // AES-CTR never fails to decrypt a wrong key; the ciphertext just decodes
    // to garbage. A wrong password surfaces here as invalid JSON.
    return {};
  }
}

/**
 * FULL decryption. Runs the entire KDF + AES-CTR chain and returns the parsed
 * sensitive payload. All intermediate key material (derived key, master
 * password, aes counter, ciphertext copies) is zeroed in a `finally` block so
 * nothing sensitive lingers in memory.
 *
 * Callers should only invoke this after {@link verifyMac} has confirmed the
 * password, but the function is defensive: a wrong password yields empty
 * results rather than throwing.
 */
export function decryptKeplr(password: string, vault: KeplrVaultParams): KeplrDecrypted {
  const keyRing = vault.keyRings[0];
  let derived: Buffer = Buffer.alloc(0);
  let masterPassword: Buffer = Buffer.alloc(0);
  let aesCounter: Buffer = Buffer.alloc(0);
  let sensitiveCipher: Buffer = Buffer.alloc(0);
  let sensitiveBuf: Buffer = Buffer.alloc(0);

  try {
    if (!keyRing) {
      return { sensitive: {}, mnemonic: null, masterSeedText: null };
    }

    derived = deriveKey(password, vault.userPasswordSalt);

    masterPassword = aes256CtrDecrypt(
      derived,
      vault.userPasswordSalt,
      vault.passwordCipher
    );

    aesCounter = aes256CtrDecrypt(
      masterPassword,
      vault.aesCounterSalt,
      vault.aesCounterCipher
    );

    sensitiveCipher = Buffer.from(keyRing.sensitiveHex, "hex");
    sensitiveBuf = aes256CtrDecrypt(masterPassword, aesCounter, sensitiveCipher);

    // sensitiveBuf is the only copy of the plaintext we need; it is read into
    // `sensitive` (an independent object) below, so we can zero it in `finally`.
    const sensitive = parseSensitivePayload(sensitiveBuf);
    const mnemonic =
      typeof sensitive.mnemonic === "string" ? sensitive.mnemonic : null;
    const masterSeedText =
      typeof sensitive.masterSeedText === "string" ? sensitive.masterSeedText : null;

    return { sensitive, mnemonic, masterSeedText };
  } finally {
    zero(derived);
    zero(masterPassword);
    zero(aesCounter);
    zero(sensitiveCipher);
    zero(sensitiveBuf);
  }
}
