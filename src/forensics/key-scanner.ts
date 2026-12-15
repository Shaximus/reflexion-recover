// Forensic private-key scanner — find plaintext raw key material in raw bytes.
//
// OFFLINE ONLY: pure byte scanning + local crypto. No network.
//
// WHAT IS SCANNED FOR (byte-level, so KeyHit.offset is exact in the original
// buffer — no string conversion, no UTF-8 replacement drift):
//
//   WIF: a MAXIMAL run of Base58 characters (alphabet minus 0/O/I/l) of
//   length exactly 51 or 52 that starts with '5', 'K' or 'L' (mainnet: 0x80
//   version byte; 51 chars = uncompressed, 52 = compressed). Decoded with the
//   dependency-free Base58Check from src/utils/base58.ts. `valid` requires:
//   checksum OK, version byte 0x80, compressed-flag byte 0x01 when present,
//   and the 32-byte key in secp256k1 range [1, n-1] (tiny-secp256k1
//   `isPrivate`). A structurally-plausible WIF with a bad checksum is still
//   reported, with valid=false, so corrupted keys remain leads for the caller.
//
//   Hex: a MAXIMAL run of hex characters of length EXACTLY 64 (a 64-char
//   window inside a longer hex blob is not reported). `valid` is the secp256k1
//   range check ONLY — 64 hex chars are common in unrelated contexts (hashes,
//   transaction ids), so the false-positive rate is high by design and the
//   caller filters on `valid` (see the brief's E2 caution). `key` is
//   normalized to lowercase.
//
//   Hex-prefixed: the same 64-hex run written as `0x` + 64 hex chars, where
//   the `0x` is immediately preceded by a non-alphanumeric byte. Reported as
//   format "hex-prefixed" at the offset of the `0`, with the bare-run double
//   report suppressed.
//
// Maximal-run semantics: candidates are delimited by any byte outside the
// respective character class. A key glued to surrounding hex/base58 noise
// (e.g. "…zz5K/L…49" inside a longer run) is therefore NOT reported; that is
// the documented cost of "exactly 51/52" / "exactly 64" detection and matches
// the brief's wording.

import * as secp256k1 from "tiny-secp256k1";
import { base58CheckDecode } from "../utils/base58.js";

/** How a private key was written in the scanned bytes. */
export type KeyFormat = "wif" | "hex" | "hex-prefixed";

/** A private key candidate found in a buffer. */
export interface KeyHit {
  /** Byte offset of the key's first character in the original buffer. */
  offset: number;
  format: KeyFormat;
  /** The key representation: the WIF string, or lowercase 64-char hex. */
  key: string;
  /**
   * Hex: secp256k1 range check only (high false-positive rate — caller
   * filters). WIF: checksum + version + range all passed.
   */
  valid: boolean;
}

/** Bitcoin Base58 alphabet: alphanumeric minus 0, O, I, l. */
const BASE58_BYTES = new Set<number>(
  "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz".split("").map(
    (ch) => ch.charCodeAt(0)
  )
);

function isHexByte(b: number): boolean {
  return (
    (b >= 0x30 && b <= 0x39) || // 0-9
    (b >= 0x41 && b <= 0x46) || // A-F
    (b >= 0x61 && b <= 0x66) // a-f
  );
}

/** Mainnet WIF first characters: '5' (0x80 uncompressed) and 'K'/'L' (compressed). */
function isWifLeadByte(b: number): boolean {
  return b === 0x35 || b === 0x4b || b === 0x4c;
}

/**
 * Validate a candidate WIF payload decoded by Base58Check:
 * 1 + 32 bytes (uncompressed) or 1 + 32 + 0x01 (compressed), version 0x80,
 * key in secp256k1 range.
 */
function validWifPayload(payload: Buffer): boolean {
  if (payload.length !== 33 && payload.length !== 34) return false;
  if (payload[0] !== 0x80) return false;
  if (payload.length === 34 && payload[33] !== 0x01) return false;
  return secp256k1.isPrivate(payload.subarray(1, 33));
}

/**
 * Scan a buffer for potential raw private keys: Base58Check WIF strings
 * (51/52 chars, starting 5/K/L) and bare / 0x-prefixed 64-hex-char keys in
 * secp256k1 range. See the header for the exact detection semantics.
 */
export function scanForPrivateKeys(buf: Buffer): KeyHit[] {
  const hits: KeyHit[] = [];

  // -- WIF pass -------------------------------------------------------------
  let i = 0;
  while (i < buf.length) {
    if (BASE58_BYTES.has(buf[i] as number)) {
      const start = i;
      while (i < buf.length && BASE58_BYTES.has(buf[i] as number)) i++;
      const runLen = i - start;
      if ((runLen === 51 || runLen === 52) && isWifLeadByte(buf[start] as number)) {
        const wif = buf.toString("latin1", start, i);
        let valid = false;
        try {
          valid = validWifPayload(base58CheckDecode(wif));
        } catch {
          valid = false; // bad Base58Check (alphabet is fine; checksum failed)
        }
        hits.push({ offset: start, format: "wif", key: wif, valid });
      }
    } else {
      i++;
    }
  }

  // -- Hex / hex-prefixed pass ------------------------------------------------
  i = 0;
  while (i < buf.length) {
    if (isHexByte(buf[i] as number)) {
      const start = i;
      while (i < buf.length && isHexByte(buf[i] as number)) i++;
      const runLen = i - start;

      // 0x-prefixed: this run is the 64 hex chars after a `0x` / `0X` that is
      // itself preceded by a non-alphanumeric byte (so "120x…" noise does not
      // masquerade as a prefix).
      if (
        runLen === 64 &&
        start >= 2 &&
        buf[start - 2] === 0x30 && // '0'
        (buf[start - 1] === 0x78 || buf[start - 1] === 0x58) && // 'x' / 'X'
        (start === 2 || !isTokenByte(buf[start - 3] as number))
      ) {
        const hex = buf.toString("latin1", start, i).toLowerCase();
        hits.push({
          offset: start - 2,
          format: "hex-prefixed",
          key: hex,
          valid: secp256k1.isPrivate(Buffer.from(hex, "hex")),
        });
        continue;
      }

      // Bare 64-hex run. Maximal by construction: the scan only enters a run
      // after a non-hex byte, and consumes to the next non-hex byte.
      if (runLen === 64) {
        const hex = buf.toString("latin1", start, i).toLowerCase();
        hits.push({
          offset: start,
          format: "hex",
          key: hex,
          valid: secp256k1.isPrivate(Buffer.from(hex, "hex")),
        });
      }
    } else {
      i++;
    }
  }

  return hits;
}

/** Byte ranges that may continue an alphanumeric run (used for 0x-prefix checks). */
function isTokenByte(b: number): boolean {
  return (
    (b >= 0x30 && b <= 0x39) ||
    (b >= 0x41 && b <= 0x5a) ||
    (b >= 0x61 && b <= 0x7a)
  );
}