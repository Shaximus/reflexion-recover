// Exodus seed.seco KDF + decryption chain.
//
// Scheme (pinned from hashcat tools/exodus2hashcat.py, hashcat module_28200.c
// + OpenCL kernel m28200, and the independent 00nx/exodus-decryptor — all
// agree):
//
//   derivedKey = scrypt(password, salt[32], N, r, p, keylen=32)
//   blobKey    = AES-256-GCM-decrypt(key=derivedKey, iv=blobKeyIv[12],
//                 ct=blobKeyCiphertext[32], tag=blobKeyTag[16])   // 32-byte key
//   plaintext  = AES-256-GCM-decrypt(key=blobKey, iv=blobIv[12],
//                 ct=blob, tag=blobTag)
//
// The GCM auth tag on the blob-key unwrap is the fast-path oracle: a wrong
// password derives a wrong key and the tag check fails — no full decryption.
//
// The blob plaintext is Exodus' proprietary seed container (optionally
// gzip-wrapped, per 00nx/exodus-decryptor). decodeSeedPayload() recovers the
// inner bytes best-effort; mapping Exodus' binary seed encoding to BIP-39
// words needs the bitcoin-seed serializer — documented TODO in plugin.ts.

import { scryptSync, createDecipheriv } from "node:crypto";
import { gunzipSync } from "node:zlib";
import type { ExodusSecoParams } from "./vault-parser.js";

/**
 * scrypt(password, salt, 32) with the file's own N/r/p. Throws only on
 * unusable parameters (maxmem headroom mirrors 00nx/exodus-decryptor).
 */
function deriveKey(password: string, p: ExodusSecoParams): Buffer {
  return scryptSync(password, p.salt, 32, { N: p.n, r: p.r, p: p.p, maxmem: p.maxmem });
}

/**
 * Unwrap the 32-byte blob key. Returns null when the GCM tag rejects the
 * password (never throws on a wrong password).
 */
function unwrapBlobKey(password: string, p: ExodusSecoParams): Buffer | null {
  const key = deriveKey(password, p);
  try {
    const decipher = createDecipheriv("aes-256-gcm", key, p.blobKeyIv);
    decipher.setAuthTag(p.blobKeyTag);
    return Buffer.concat([decipher.update(p.blobKeyCiphertext), decipher.final()]);
  } catch {
    return null;
  } finally {
    key.fill(0);
  }
}

/** Fast-path verification: does the password unwrap the blob key? Never throws. */
export function verify(password: string, params: ExodusSecoParams): boolean {
  try {
    const blobKey = unwrapBlobKey(password, params);
    if (blobKey === null) return false;
    blobKey.fill(0);
    return true;
  } catch {
    return false;
  }
}

/**
 * FULL decryption. Returns the raw seed payload bytes, or null when the
 * password is wrong. The blob key is zeroed before returning.
 */
export function decryptSeed(password: string, params: ExodusSecoParams): Buffer | null {
  const blobKey = unwrapBlobKey(password, params);
  if (blobKey === null) return null;
  try {
    const decipher = createDecipheriv("aes-256-gcm", blobKey, params.blobIv);
    decipher.setAuthTag(params.blobTag);
    return Buffer.concat([decipher.update(params.blob), decipher.final()]);
  } catch {
    return null;
  } finally {
    blobKey.fill(0);
  }
}

/**
 * Best-effort unwrap of Exodus' seed container (00nx/exodus-decryptor order):
 *   1. gzip-wrapped payload -> gunzip
 *   2. 4-byte big-endian length prefix -> slice
 *   3. raw bytes
 * Returns the innermost bytes plus a note of which layer applied (for logs).
 */
export function decodeSeedPayload(
  plaintext: Buffer
): { bytes: Buffer; layer: "gzip" | "length-prefixed" | "raw" } {
  // Layer 1: gzip (magic 1f 8b).
  if (plaintext.length > 2 && plaintext[0] === 0x1f && plaintext[1] === 0x8b) {
    try {
      return { bytes: gunzipSync(plaintext, { maxOutputLength: 4 * 1024 * 1024 }), layer: "gzip" };
    } catch {
      // Not valid gzip after all — fall through.
    }
  }
  // Layer 2: 4-byte big-endian length prefix covering a prefix of the buffer.
  if (plaintext.length >= 4) {
    const length = plaintext.readUInt32BE(0);
    if (length > 0 && length + 4 <= plaintext.length) {
      return { bytes: plaintext.subarray(4, length + 4), layer: "length-prefixed" };
    }
  }
  return { bytes: plaintext, layer: "raw" };
}