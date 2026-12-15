// Cosmostation KDF + AES chain — the verify oracle and the decryption.
//
// Two independent secrets live in a Cosmostation vault:
//
//   1. Password check (fast path, no decryption):
//        comparisonPasswordHash == hex(sha512(password))
//      Source: src/utils/crypto/password.ts — crypto-js sha512, enc-hex.
//
//   2. Mnemonic decryption (trial-decrypt fallback / full decrypt):
//        encryptedMnemonic is a CryptoJS `AES.encrypt(mnemonic, password)`
//        output string. With a STRING key CryptoJS uses the OpenSSL-compatible
//        envelope: base64("Salted__" || 8-byte salt || ciphertext) where
//        key/IV come from EVP_BytesToKey with MD5 (1 pass over a 48-byte
//        output = 3 MD5 rounds; CryptoJS keySize=256 bits, ivSize=128 bits):
//          D1 = MD5(password || salt)               // 16 bytes
//          D2 = MD5(D1 || password || salt)         // 16 bytes
//          D3 = MD5(D2 || password || salt)         // 16 bytes
//          key = D1 || D2 (32 bytes, AES-256)       iv = D3 (16 bytes)
//        cipher: AES-256-CBC, PKCS#7 padding.
//      Source: crypto-js core (OpenSSL-compatible stringify/parse + EvpKDF) —
//      the same scheme the `openssl enc -aes-256-cbc -md md5` CLI emits;
//      pinned against real OpenSSL output in tests/unit/cosmostation.test.ts.
//
// A wrong password makes CBC decryption fail on PKCS#7 unpadding (caught) or
// produce garbage that fails the sha512(mnemonic) restore-string check. Both
// oracles are used: restore-string first (exact), padding+wordcount as
// fallback when the vault has no encryptedRestoreString.

import { createHash, createDecipheriv } from "node:crypto";
import type { CosmostationAccount } from "./vault-parser.js";

/** The CryptoJS/OpenSSL envelope magic: "Salted__". */
const SALTED_MAGIC = Buffer.from("Salted__", "ascii");

/**
 * EVP_BytesToKey-MD5 (OpenSSL / CryptoJS EvpKDF): the 32-byte key is D1||D2
 * and the 16-byte IV is D3, where D_i = MD5(D_{i-1} || password || salt).
 * Verified against `openssl enc -aes-256-cbc -md md5` output in the tests.
 */
export function evpBytesToKeyMd5(password: Buffer, salt: Buffer): { key: Buffer; iv: Buffer } {
  const md5 = (...parts: Buffer[]): Buffer => {
    const h = createHash("md5");
    for (const part of parts) h.update(part);
    return h.digest();
  };
  const d1 = md5(password, salt);
  const d2 = md5(d1, password, salt);
  const d3 = md5(d2, password, salt);
  return { key: Buffer.concat([d1, d2]), iv: d3 };
}

/** Decode the CryptoJS base64 envelope into salt + ciphertext. Throws on a bad envelope. */
export function decodeEnvelope(envelope: string): { salt: Buffer; ciphertext: Buffer } {
  const raw = Buffer.from(envelope.trim(), "base64");
  if (raw.length < SALTED_MAGIC.length + 8 + 16) {
    throw new Error("Cosmostation envelope too short");
  }
  if (!raw.subarray(0, SALTED_MAGIC.length).equals(SALTED_MAGIC)) {
    throw new Error("Cosmostation envelope missing the 'Salted__' prefix");
  }
  return { salt: raw.subarray(8, 16), ciphertext: raw.subarray(16) };
}

/**
 * Trial-decrypt one account's encryptedMnemonic with a candidate password.
 * Returns the UTF-8 plaintext, or null when the password is wrong (padding
 * failure) — never throws on a wrong password.
 */
export function tryDecryptMnemonic(account: CosmostationAccount, password: string): string | null {
  let salt: Buffer;
  let ciphertext: Buffer;
  try {
    ({ salt, ciphertext } = decodeEnvelope(account.encryptedMnemonic));
  } catch {
    return null;
  }
  const { key, iv } = evpBytesToKeyMd5(Buffer.from(password, "utf8"), salt);
  try {
    const decipher = createDecipheriv("aes-256-cbc", key, iv);
    const plaintext = Buffer.concat([decipher.update(ciphertext), decipher.final()]);
    return plaintext.toString("utf8");
  } catch {
    // PKCS#7 unpadding failure -> wrong password (CryptoJS behaves the same way).
    return null;
  }
}

/**
 * Confirm a candidate plaintext mnemonic against the vault's restore string:
 * hex(sha512(plaintext)) === encryptedRestoreString. Returns true when the
 * vault carries no restore string (nothing to confirm against).
 */
export function confirmRestoreString(
  plaintext: string,
  account: CosmostationAccount
): boolean {
  if (account.encryptedRestoreString === null) return true;
  const digest = createHash("sha512").update(plaintext, "utf8").digest("hex");
  return digest === account.encryptedRestoreString;
}

/**
 * Fast-path verification. Preferred oracle: sha512(password) vs
 * comparisonPasswordHash (no decryption needed). Fallback (no hash stored):
 * trial-decrypt and require the restore-string/wording oracle to pass.
 * Deterministic; never throws on a wrong password.
 */
export function verify(password: string, vault: {
  accounts: CosmostationAccount[];
  comparisonPasswordHash: string | null;
}): boolean {
  try {
    if (vault.comparisonPasswordHash !== null) {
      const digest = createHash("sha512").update(password, "utf8").digest("hex");
      if (digest === vault.comparisonPasswordHash) return true;
      // Hash present but mismatched: still allow the trial-decrypt fallback
      // for vaults whose hash was written by an older extension version —
      // a wrong password simply fails both oracles.
    }
    for (const account of vault.accounts) {
      const plaintext = tryDecryptMnemonic(account, password);
      if (plaintext !== null && confirmRestoreString(plaintext, account)) {
        // A plausible plaintext that also matches the restore string is a hit.
        // Without a restore string, require BIP-39-ish wording (12-24 words).
        const words = plaintext.trim().split(/\s+/);
        if (account.encryptedRestoreString !== null || [12, 15, 18, 21, 24].includes(words.length)) {
          return true;
        }
      }
    }
    return false;
  } catch {
    return false;
  }
}

/**
 * FULL decryption: decrypt every account's mnemonic. Returns the first
 * plaintext mnemonic (Cosmostation exports one mnemonic per account; the
 * first decryptable account is the recovery target). Throws only when no
 * account decrypts with the given password.
 */
export function decryptMnemonics(
  password: string,
  vault: { accounts: CosmostationAccount[] }
): string[] {
  const out: string[] = [];
  for (const account of vault.accounts) {
    const plaintext = tryDecryptMnemonic(account, password);
    if (plaintext !== null && confirmRestoreString(plaintext, account)) {
      out.push(plaintext);
    }
  }
  if (out.length === 0) {
    throw new Error("Cosmostation: no account mnemonic decrypts with this password");
  }
  return out;
}