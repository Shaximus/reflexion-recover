// Aegis KDF + key unwrapping — the verify oracle.
//
// The chain (Aegis docs/vault.md and the official docs/decrypt.py):
//   password --scrypt(N=n, r, p, salt, 32)--> slot key
//   slot key --AES-256-GCM--> unwraps slot.key (key_params nonce/tag) --> master key
//   master key --AES-256-GCM--> decrypts db (header.params nonce/tag) --> vault JSON
//
// VERIFICATION ORACLE: the GCM auth tag on the wrapped master key. A wrong
// password derives a wrong slot key, the tag check fails, and verify() reports
// found:false — WITHOUT throwing (the cracker calls this per candidate).
//
// NOTE: scrypt must be SYNC here — the cracker's verifyBatch path is
// synchronous, so the async scryptKey helper cannot serve this plugin.

import { scryptKeySync, aes256GcmDecrypt } from "../../utils/crypto-helpers.js";
import type { AegisCryptoParams, AegisPasswordSlot } from "./vault-parser.js";

/** Aegis' production scrypt parameters (identical to Android FDE). */
export const AEGIS_DEFAULT_SCRYPT = { N: 32768, r: 8, p: 1 } as const;

/** scrypt(password, slot.salt, n/r/p from the slot) -> 32-byte slot key. */
export function deriveSlotKey(password: string, slot: AegisPasswordSlot): Buffer {
  return scryptKeySync(password, slot.salt, slot.n, slot.r, slot.p, 32);
}

/**
 * Try to unwrap the 32-byte master key from ONE password slot.
 * Returns the master key on success, null when the GCM tag rejects the key.
 * The derived slot key is always zeroed before returning.
 */
export function tryUnlockSlot(password: string, slot: AegisPasswordSlot): Buffer | null {
  const slotKey = deriveSlotKey(password, slot);
  try {
    const { plaintext, valid } = aes256GcmDecrypt(slotKey, slot.keyNonce, slot.key, slot.keyTag);
    return valid ? plaintext : null;
  } finally {
    slotKey.fill(0);
  }
}

/**
 * Try every password slot until one unlocks the master key.
 * Returns null when no slot accepts the password. Never throws on a wrong password.
 */
export function unlockMasterKey(password: string, params: AegisCryptoParams): Buffer | null {
  for (const slot of params.slots) {
    try {
      const masterKey = tryUnlockSlot(password, slot);
      if (masterKey) return masterKey;
    } catch {
      // A malformed slot must not kill the whole attempt — try the next one.
    }
  }
  return null;
}

/**
 * Fast-path verification: does this password unlock any password slot?
 * Deterministic: correct -> true, wrong -> false. Never throws.
 */
export function verify(password: string, params: AegisCryptoParams): boolean {
  const masterKey = unlockMasterKey(password, params);
  if (masterKey === null) return false;
  masterKey.fill(0);
  return true;
}

/**
 * Decrypt the vault database with an unlocked master key.
 * Returns the plaintext vault JSON bytes, or null on GCM tag failure
 * (i.e. a tampered db/params — should not happen after a slot verified).
 */
export function decryptDb(masterKey: Buffer, params: AegisCryptoParams): Buffer | null {
  const { plaintext, valid } = aes256GcmDecrypt(
    masterKey,
    params.dbNonce,
    params.dbCipher,
    params.dbTag
  );
  return valid ? plaintext : null;
}
