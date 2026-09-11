// Credential encryption for the recovery report (guide §5.8 / §8.4).
//
// The recovered secret material (password, mnemonic, private keys) is ENCRYPTED
// behind a client-chosen protection password using AES-256-GCM — NOT stored in
// plaintext. The key is derived from the password + a random salt via PBKDF2, so
// an attacker who steals the .enc file cannot decrypt without the password.
//
// Invariants:
//   - The raw protection password is NEVER persisted. `protectionPassword` holds
//     a SHA-256 *verifier* hash only, so a decrypt attempt can be checked
//     without re-deriving and the password itself never lands on disk.
//   - The GCM auth tag is appended to the ciphertext (one `ciphertext` field
//     carries both), and re-checked on decrypt.
//
// OFFLINE ONLY: no network calls.

import {
  random,
  pbkdf2Sha256,
  aes256GcmEncrypt,
  aes256GcmDecrypt,
  sha256,
  constantTimeEqual,
} from "../utils/crypto-helpers.js";
import type { EncryptedCredentials } from "../types/report.js";

/** PBKDF2 iterations for key derivation (guide: a modest, bounded stretch). */
const KDF_ITERATIONS = 200_000;
/** GCM auth-tag length (bytes) — appended to the ciphertext. */
const TAG_LENGTH = 16;

/** Derive a 32-byte AES-256 key from a password + salt (PBKDF2-HMAC-SHA256). */
function deriveKey(password: string, salt: Buffer): Buffer {
  return pbkdf2Sha256(password, salt, KDF_ITERATIONS, 32);
}

/**
 * Encrypt `plaintext` (the recovered secret) behind `password`. Returns the
 * {@link EncryptedCredentials} record to embed in the report. The raw password
 * is not stored — only a SHA-256 verifier hash of it.
 */
export function encryptCredentials(plaintext: string, password: string): EncryptedCredentials {
  const salt = random(16);
  const iv = random(12); // GCM standard IV length.
  const key = deriveKey(password, salt);

  const { ciphertext, tag } = aes256GcmEncrypt(key, iv, Buffer.from(plaintext, "utf8"));
  // Carry cipher text + auth tag together in the single `ciphertext` field.
  const combined = Buffer.concat([ciphertext, tag]);

  return {
    // Verifier hash only — the raw password is never persisted.
    protectionPassword: (sha256(Buffer.from(password, "utf8"), true) as string),
    salt: salt.toString("hex"),
    iv: iv.toString("hex"),
    ciphertext: combined.toString("base64"),
    integrityHash: (sha256(combined, true) as string),
  };
}

/**
 * Decrypt an {@link EncryptedCredentials} record back to `plaintext` using the
 * client-chosen `password`. Throws if the password is wrong (GCM auth failure).
 */
export function decryptCredentials(enc: EncryptedCredentials, password: string): string {
  const salt = Buffer.from(enc.salt, "hex");
  const iv = Buffer.from(enc.iv, "hex");
  const combined = Buffer.from(enc.ciphertext, "base64");
  const tag = combined.subarray(combined.length - TAG_LENGTH);
  const ciphertext = combined.subarray(0, combined.length - TAG_LENGTH);

  const key = deriveKey(password, salt);
  const { plaintext, valid } = aes256GcmDecrypt(key, iv, ciphertext, tag);
  if (!valid) {
    // Wrong password (or corrupt data) — the GCM auth tag did not validate.
    throw new Error("decryption failed: incorrect password or corrupted data");
  }
  return plaintext.toString("utf8");
}

/**
 * Check the stored verifier hash without re-deriving the key. True iff the
 * supplied password matches the one used to encrypt. (Cheap; used to reject
 * wrong-password attempts fast.)
 */
export function verifyPassword(enc: EncryptedCredentials, password: string): boolean {
  const hash = sha256(Buffer.from(password, "utf8"), true) as string;
  // Constant-time comparison (guide §8.4): a plain `===` on the hex strings
  // leaks how close a wrong guess is (short-circuit on first differing char).
  // Compare the 32-byte digests as buffers constant-time instead.
  return constantTimeEqual(Buffer.from(hash, "hex"), Buffer.from(enc.protectionPassword, "hex"));
}
