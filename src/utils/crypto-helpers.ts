// Common crypto utility functions. Node's crypto is OpenSSL-backed (guide §3).
// Shared by plugins and the cracker. No wallet-specific logic here.
//
// Security invariant (guide §8.3): this module performs NO network calls.

import {
  pbkdf2Sync as nodePbkdf2Sync,
  randomBytes,
  createHash,
  createHmac,
  createCipheriv,
  createDecipheriv,
  scrypt as scryptNode,
  scryptSync as nodeScryptSync,
} from "node:crypto";

// ---------------------------------------------------------------------------
// Key derivation
// ---------------------------------------------------------------------------

// Node's pbkdf2Sync signature: (password, salt, iterations, keylen, { digest })
function pbkdf2Sync(
  password: string,
  salt: Buffer,
  iterations: number,
  keylen: number,
  hash: "sha256" | "sha512" | "sha1"
): Buffer {
  return nodePbkdf2Sync(password, salt, iterations, keylen, hash);
}

/** PBKDF2-HMAC-SHA256. Used by Keplr (4000 iterations) and Metamask (600000). */
export function pbkdf2Sha256(password: string, salt: Buffer, iterations: number, keylen = 32): Buffer {
  return pbkdf2Sync(password, salt, iterations, keylen, "sha256");
}

/** PBKDF2-HMAC-SHA512. Used by Electrum modern (1024 iterations). */
export function pbkdf2Sha512(password: string, salt: Buffer, iterations: number, keylen = 64): Buffer {
  return pbkdf2Sync(password, salt, iterations, keylen, "sha512");
}

/** PBKDF2-HMAC-SHA1. Used by Bitcoin Core wallet.dat mkey (via hashcat -m 11300). */
export function pbkdf2Sha1(password: string, salt: Buffer, iterations: number, keylen = 32): Buffer {
  return pbkdf2Sync(password, salt, iterations, keylen, "sha1");
}

/** scrypt. Used by BIP-38 (N=16384, r=8, p=8). Returns 64-byte key. */
export function scryptKey(
  password: string,
  salt: Buffer,
  N = 16384,
  r = 8,
  p = 8,
  keylen = 64
): Promise<Buffer> {
  return new Promise((resolve, reject) => {
    scryptNode(password, salt, keylen, { N, r, p, maxmem: 64 * 1024 * 1024 }, (err, derivedKey) => {
      if (err) reject(err);
      else resolve(derivedKey);
    });
  });
}

/**
 * Synchronous scrypt. Used by Aegis (N=32768, r=8, p=1), whose verify path must
 * be sync — the cracker's verifyBatch is synchronous, so the async scryptKey
 * cannot serve it. maxmem: 128*N*r = 32 MiB at Aegis defaults — exactly Node's
 * default scrypt ceiling — so explicit headroom is required or derivation
 * throws "memory limit exceeded".
 */
export function scryptKeySync(
  password: string,
  salt: Buffer,
  N = 32768,
  r = 8,
  p = 1,
  keylen = 32
): Buffer {
  const maxmem = Math.max(64 * 1024 * 1024, 2 * 128 * N * r * p);
  return nodeScryptSync(password, salt, keylen, { N, r, p, maxmem });
}

// ---------------------------------------------------------------------------
// Hashing
// ---------------------------------------------------------------------------

/** SHA-256. Returns Buffer, or hex string if hex=true. */
export function sha256(input: Buffer, hex = false): Buffer | string {
  const out = createHash("sha256").update(input).digest();
  return hex ? out.toString("hex") : out;
}

/** SHA-512. Returns Buffer, or hex string if hex=true. */
export function sha512(input: Buffer, hex = false): Buffer | string {
  const out = createHash("sha512").update(input).digest();
  return hex ? out.toString("hex") : out;
}

/** Double SHA-512 (Bitcoin-style key stretching). */
export function sha512x2(input: Buffer): Buffer {
  return createHash("sha512").update(createHash("sha512").update(input).digest()).digest();
}

/** HMAC-SHA256. */
export function hmacSha256(key: Buffer, data: Buffer): Buffer {
  return createHmac("sha256", key).update(data).digest();
}

// ---------------------------------------------------------------------------
// Symmetric ciphers
// ---------------------------------------------------------------------------

/** AES-256-CTR decrypt. Keplr's core primitive. */
export function aes256CtrDecrypt(key: Buffer, iv: Buffer, ciphertext: Buffer): Buffer {
  const decipher = createDecipheriv("aes-256-ctr", key, iv);
  return Buffer.concat([decipher.update(ciphertext), decipher.final()]);
}

/** AES-256-CTR encrypt (for synthetic fixture generation). */
export function aes256CtrEncrypt(key: Buffer, iv: Buffer, plaintext: Buffer): Buffer {
  const cipher = createCipheriv("aes-256-ctr", key, iv);
  return Buffer.concat([cipher.update(plaintext), cipher.final()]);
}

/** AES-256-CBC decrypt (Bitcoin Core, BIP-38). */
export function aes256CbcDecrypt(key: Buffer, iv: Buffer, ciphertext: Buffer): Buffer {
  const decipher = createDecipheriv("aes-256-cbc", key, iv);
  return Buffer.concat([decipher.update(ciphertext), decipher.final()]);
}

/** AES-256-CBC encrypt (for synthetic fixture generation). */
export function aes256CbcEncrypt(key: Buffer, iv: Buffer, plaintext: Buffer): Buffer {
  const cipher = createCipheriv("aes-256-cbc", key, iv);
  return Buffer.concat([cipher.update(plaintext), cipher.final()]);
}

/** AES-256-GCM decrypt (Metamask). Returns plaintext and whether the auth tag validated. */
export function aes256GcmDecrypt(
  key: Buffer,
  iv: Buffer,
  ciphertext: Buffer,
  tag: Buffer
): { plaintext: Buffer; valid: boolean } {
  const decipher = createDecipheriv("aes-256-gcm", key, iv);
  decipher.setAuthTag(tag);
  try {
    const plaintext = Buffer.concat([decipher.update(ciphertext), decipher.final()]);
    return { plaintext, valid: true };
  } catch {
    return { plaintext: Buffer.alloc(0), valid: false };
  }
}

/** AES-256-GCM encrypt (Metamask fixture generation). Returns ciphertext + auth tag. */
export function aes256GcmEncrypt(
  key: Buffer,
  iv: Buffer,
  plaintext: Buffer
): { ciphertext: Buffer; tag: Buffer } {
  const cipher = createCipheriv("aes-256-gcm", key, iv);
  const ciphertext = Buffer.concat([cipher.update(plaintext), cipher.final()]);
  const tag = cipher.getAuthTag();
  return { ciphertext, tag };
}

// ---------------------------------------------------------------------------
// Misc
// ---------------------------------------------------------------------------

/** Random bytes. */
export function random(len: number): Buffer {
  return randomBytes(len);
}

/** Constant-time comparison. Returns true iff equal length and equal bytes. */
export function constantTimeEqual(a: Buffer, b: Buffer): boolean {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) {
    const av = a[i] ?? 0;
    const bv = b[i] ?? 0;
    diff |= av ^ bv;
  }
  return diff === 0;
}
