// Eternl KDF + decryption — the verify oracle.
//
// Scheme (pinned from hashcat m37700; see vault-parser.ts for provenance):
//   key       = PBKDF2-HMAC-SHA512(password, salt[32], 210012, 32)
//   plaintext = ChaCha20-Poly1305(key, nonce[12]) over ct, tag[16] checked
//
// VERIFICATION ORACLE: the Poly1305 tag. A wrong password derives a wrong key
// and the AEAD tag check fails — verify() reports found:false WITHOUT
// throwing (the cracker calls this per candidate). The 210k PBKDF2 rounds
// make each candidate ~0.1-0.3s on CPU, comparable to MetaMask's 600k-round
// path; the GPU fast-path is hashcat -m 37700.

import { createDecipheriv } from "node:crypto";
import { pbkdf2Sha512 } from "../../utils/crypto-helpers.js";
import type { EternlVaultParams } from "./vault-parser.js";

/** Derive the 32-byte ChaCha20-Poly1305 key from the password. */
export function deriveKey(password: string, params: EternlVaultParams): Buffer {
  return pbkdf2Sha512(password, params.salt, params.iterations, 32);
}

/**
 * Try to decrypt the root-key blob. Returns the plaintext on tag success,
 * null on tag failure. Never throws on a wrong password.
 */
export function tryDecrypt(password: string, params: EternlVaultParams): Buffer | null {
  const key = deriveKey(password, params);
  try {
    const decipher = createDecipheriv("chacha20-poly1305", key, params.nonce);
    decipher.setAuthTag(params.tag);
    return Buffer.concat([decipher.update(params.ciphertext), decipher.final()]);
  } catch {
    return null;
  } finally {
    key.fill(0);
  }
}

/**
 * Fast-path verification: does the password's derived key pass the Poly1305
 * tag check? Deterministic; never throws.
 */
export function verify(password: string, params: EternlVaultParams): boolean {
  try {
    const plaintext = tryDecrypt(password, params);
    if (plaintext === null) return false;
    plaintext.fill(0);
    return true;
  } catch {
    return false;
  }
}