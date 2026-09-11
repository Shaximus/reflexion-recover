// Self-contained Base58 / Base58Check.
//
// WHY THIS EXISTS: the installed `bs58` / `bs58check` packages are ESM-only and
// behave inconsistently across CJS/ESM interop (they can fail to expose
// `.encode`/`.decode` under `require`, and have produced incorrect prefixes in
// earlier tasks). For correctness-critical output — BIP-38 `6P` strings — we
// therefore ship a tiny, dependency-free BigInt implementation that we can
// fully control and unit-test for round-trip fidelity.
//
// The Bitcoin Base58 alphabet excludes 0, O, I, l (ambiguous characters).
// Base58Check appends a 4-byte checksum = SHA256(SHA256(payload))[0..3].
//
// OFFLINE ONLY. No network access anywhere.

import { createHash } from "node:crypto";

/** The Bitcoin Base58 alphabet (58 characters). */
const ALPHABET =
  "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";

const BASE = 58n;

const CHAR_TO_VALUE: Record<string, number> = {};
for (let i = 0; i < ALPHABET.length; i++) {
  const ch = ALPHABET[i];
  if (ch !== undefined) CHAR_TO_VALUE[ch] = i;
}

/**
 * Encode bytes to a Base58 string (no checksum). Leading zero bytes in the
 * input map to leading "1" characters in the output, per the Bitcoin spec.
 */
export function base58Encode(input: Buffer): string {
  // Interpret the byte array as a big-endian integer.
  let n = 0n;
  for (const b of input) {
    n = n * 256n + BigInt(b);
  }

  let out = "";
  while (n > 0n) {
    const rem = Number(n % BASE);
    n = n / BASE;
    out = ALPHABET[rem] + out;
  }

  // Each leading zero byte encodes as a leading "1".
  let leadingZeros = 0;
  for (const b of input) {
    if (b === 0) leadingZeros++;
    else break;
  }
  return "1".repeat(leadingZeros) + out;
}

/**
 * Decode a Base58 string (no checksum) back to bytes. Leading "1" characters
 * map to leading zero bytes. Throws on any character outside the alphabet.
 */
export function base58Decode(str: string): Buffer {
  let n = 0n;
  for (const ch of str) {
    const v = CHAR_TO_VALUE[ch];
    if (v === undefined) {
      throw new Error(`Invalid Base58 character: "${ch}"`);
    }
    n = n * BASE + BigInt(v);
  }

  const out: number[] = [];
  while (n > 0n) {
    out.unshift(Number(n % 256n));
    n = n / 256n;
  }

  // Each leading "1" decodes to a leading zero byte.
  let leadingOnes = 0;
  for (const ch of str) {
    if (ch === "1") leadingOnes++;
    else break;
  }
  for (let i = 0; i < leadingOnes; i++) {
    out.unshift(0);
  }

  return Buffer.from(out);
}

/** Double SHA-256 (the Base58Check checksum primitive). */
export function doubleSha256(input: Buffer): Buffer {
  return createHash("sha256")
    .update(createHash("sha256").update(input).digest())
    .digest();
}

/**
 * Base58Check-encode a payload: append a 4-byte checksum and Base58-encode the
 * whole thing. This is what produces the `6P` / `1` / `3` / `bc1`-family
 * strings in the Bitcoin ecosystem.
 */
export function base58CheckEncode(payload: Buffer): string {
  const checksum = doubleSha256(payload).subarray(0, 4);
  return base58Encode(Buffer.concat([payload, checksum]));
}

/**
 * Base58Check-decode a string. Validates the 4-byte checksum (throws on a bad
 * checksum) and returns ONLY the payload (checksum stripped).
 */
export function base58CheckDecode(str: string): Buffer {
  const decoded = base58Decode(str.trim());
  if (decoded.length < 5) {
    throw new Error("Base58Check: input too short to contain a checksum");
  }
  const payload = decoded.subarray(0, decoded.length - 4);
  const providedChecksum = decoded.subarray(decoded.length - 4);
  const expectedChecksum = doubleSha256(payload).subarray(0, 4);
  for (let i = 0; i < 4; i++) {
    if (expectedChecksum[i] !== providedChecksum[i]) {
      throw new Error("Base58Check: checksum mismatch");
    }
  }
  return Buffer.from(payload);
}
