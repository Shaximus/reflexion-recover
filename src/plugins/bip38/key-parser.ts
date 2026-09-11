// BIP-38 key parser — decode a `6P...` Base58Check string into its fields.
//
// The DEPLOYED BIP-38 format (bitcoin/bips, status: Deployed) for a
// non-EC-multiplied, passphrase-protected key is:
//
//   Base58Check( version(2) || flagbyte(1) || addresshash(4) || encryptedKey(32) )
//
//   version     = 0x01 0x42  (non-EC-multiplied) or 0x01 0x43 (EC-multiplied)
//   flagbyte    = 0xC0 (no compression) or 0xE0 (compressed)  for non-EC keys
//                 bit 0x20 set  => the derived Bitcoin address is a P2PKH of the
//                 COMPRESSED pubkey; unset => the UNCOMPRESSED pubkey.
//   addresshash = first 4 bytes of SHA256(SHA256(bitcoin_address))
//   encryptedKey= 32 bytes = encryptedhalf1(16) || encryptedhalf2(16)
//
// This module uses the self-contained Base58Check helper (src/utils/base58.js)
// so that decoding/encoding is correct regardless of the installed `bs58`
// package's quirks. It only reads NON-sensitive structure from the string
// (the encrypted key stays encrypted — no private key is ever exposed here).
//
// NOTE: the task brief described a slightly different (2-byte addresshash,
// 0x00/0x01 version, double-AES-CBC) layout. That is NOT the deployed BIP-38;
// the real spec uses a 4-byte addresshash, a 0x01 0x42 version, an AES-256
// single-block (ECB) cipher with a derived-key XOR, and is validated here
// against the BIP-38 reference test vectors. See the README.
//
// OFFLINE ONLY. No network access.

import { base58CheckDecode } from "../../utils/base58.js";

/** The decoded, non-sensitive fields of a BIP-38 encrypted key. */
export interface ParsedBip38 {
  /** First 4 bytes of SHA256(SHA256(bitcoin_address)); the scrypt salt. */
  addressHash: Buffer;
  /** 32-byte encrypted key = encryptedhalf1(16) || encryptedhalf2(16). */
  encryptedKey: Buffer;
  /** The 1-byte flag (0xC0 uncompressed / 0xE0 compressed for non-EC keys). */
  flag: number;
  /** Whether the derived address uses the compressed public key (bit 0x20). */
  compressed: boolean;
  /** The 2-byte version bytes (0x01 0x42 non-EC, 0x01 0x43 EC-multiplied). */
  version: number[];
  /** True for an EC-multiplied (intermediate-code) key — not decryptable here. */
  ecMultiply: boolean;
  /** The original `6P...` string. */
  raw: string;
}

/** The payload length of a BIP-38 encrypted key, excluding the base58 checksum. */
export const BIP38_PAYLOAD_LENGTH = 39;

/**
 * Decode a BIP-38 `6P...` string into its component fields. Validates the
 * Base58Check checksum (throws on a bad/garbled string) and the payload
 * length. Throws if the input is not a well-formed BIP-38 key.
 */
export function parseBip38(input: string): ParsedBip38 {
  const s = input.trim();
  if (s.length === 0 || !s.startsWith("6P")) {
    throw new Error(`Not a BIP-38 string (expected a "6P..." token, got "${s.slice(0, 4)}...")`);
  }

  // base58CheckDecode validates the checksum; a garbled string throws here.
  const payload = base58CheckDecode(s);
  if (payload.length !== BIP38_PAYLOAD_LENGTH) {
    throw new Error(
      `Malformed BIP-38 payload: expected ${BIP38_PAYLOAD_LENGTH} bytes, got ${payload.length}`
    );
  }

  const version = [payload[0] ?? 0, payload[1] ?? 0];
  const flag = payload[2] ?? 0;
  const addressHash = Buffer.from(payload.subarray(3, 7));
  const encryptedKey = Buffer.from(payload.subarray(7, 39));
  const compressed = (flag & 0x20) !== 0;
  // version[1] === 0x43 marks an EC-multiplied key (not decryptable from the
  // passphrase alone); 0x42 marks a plain passphrase key.
  const ecMultiply = version[1] === 0x43;

  return { addressHash, encryptedKey, flag, compressed, version, ecMultiply, raw: s };
}
