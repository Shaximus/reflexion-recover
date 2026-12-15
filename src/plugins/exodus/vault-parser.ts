// Exodus desktop `seed.seco` (SECO v0) parser.
//
// Layout pinned from TWO independent sources that agree byte-for-byte:
//   - hashcat tools/exodus2hashcat.py (hashcat master, mode 28200 extractor)
//   - 00nx/exodus-decryptor index.js (independent Node reference implementation)
//
// File layout (all integers big-endian):
//   [0,4)     magic "SECO"
//   [4,8)     version uint32 = 0
//   [8,12)    padding
//   [12]      versionTagLength (uint8), tag = "seco-v0-scrypt-aes" at [13, 13+len)
//   ...       app name/version length-prefixed strings; zero padding to 224
//   [224,256) checksum = SHA-256( metadata[256] || blobLength[4] || blob )
//   [256,512) metadata (256 bytes):
//     [256,288)  salt            32 bytes
//     [288,292) scrypt N         uint32
//     [292,296) scrypt r         uint32
//     [296,300) scrypt p         uint32
//     [300,332) cipher string    "aes-256-gcm", NUL-padded to 32
//     [332,344) blobKey IV       12 bytes
//     [344,360) blobKey tag      16 bytes
//     [360,392) blobKey cipher   32 bytes  (AES-256-GCM ct of the 32-byte blob key)
//     [392,404) blob IV           12 bytes
//     [404,420) blob tag          16 bytes
//     [420,512) zero padding (92 bytes)
//   [512,516) blob length uint32
//   [516,...)  blob — AES-256-GCM ct of the seed payload (Exodus' proprietary
//              seed encoding; may additionally be gzip-wrapped — kdf.ts tries)
//
// NOTE: the checksum covers the RAW 256-byte metadata region (the zero padding
// included) — equivalent to exodus2hashcat.py's field-by-field sha256 with an
// explicit 92-zero-byte pad, because the padding is zeros in valid files.

import { readFileSync, statSync } from "node:fs";
import { createHash } from "node:crypto";
import { join } from "node:path";
import type { WalletInput } from "../../types/wallet.js";

const HEADER_SIZE = 224;
const CHECKSUM_SIZE = 32;
const METADATA_SIZE = 256;
export const SECO_MAGIC = Buffer.from("SECO", "ascii");
export const SECO_VERSION_TAG = "seco-v0-scrypt-aes";
const CIPHER = "aes-256-gcm";

/** Metadata offsets within the 256-byte metadata block. */
const OFF = {
  salt: 0,
  n: 32,
  r: 36,
  p: 40,
  cipher: 44,
  blobKeyIv: 76,
  blobKeyTag: 88,
  blobKeyCiphertext: 104,
  blobIv: 136,
  blobTag: 148,
} as const;

/** Parsed SECO v0 file, normalized to Buffers. */
export interface ExodusSecoParams {
  salt: Buffer;
  n: number;
  r: number;
  p: number;
  blobKeyIv: Buffer;
  blobKeyTag: Buffer;
  blobKeyCiphertext: Buffer;
  blobIv: Buffer;
  blobTag: Buffer;
  blob: Buffer;
  /** Max scrypt memory Node should allow (mirrors 00nx/exodus-decryptor). */
  maxmem: number;
  /** The stored app passphrase from passphrase.json, when the input was a
   *  directory (or a seed.seco with a sibling passphrase.json). This is the
   *  "no custom password" path: Exodus keeps the decryption phrase here. */
  storedPassphrase: string | null;
}

/** True when the buffer starts with the SECO magic (detection helper). */
export function isSecoFile(bytes: Buffer): boolean {
  return bytes.length >= 4 && bytes.subarray(0, 4).equals(SECO_MAGIC);
}

/** Parse the raw seed.seco bytes. Throws on a malformed / unsupported file. */
export function parseSecoBytes(bytes: Buffer): Omit<ExodusSecoParams, "storedPassphrase"> {
  const bodyStart = HEADER_SIZE + CHECKSUM_SIZE + METADATA_SIZE;
  if (bytes.length < bodyStart + 4) {
    throw new Error("Exodus SECO file is truncated");
  }
  if (!bytes.subarray(0, 4).equals(SECO_MAGIC)) {
    throw new Error("Not a SECO file (bad magic)");
  }
  const version = bytes.readUInt32BE(4);
  const tagLen = bytes[12] ?? 0;
  const versionTag = bytes.toString("utf8", 13, 13 + tagLen);
  if (version !== 0 || (tagLen > 0 && versionTag !== SECO_VERSION_TAG)) {
    throw new Error(`Unsupported SECO version (v${version} "${versionTag}")`);
  }

  const metaStart = HEADER_SIZE + CHECKSUM_SIZE;
  const metadata = bytes.subarray(metaStart, metaStart + METADATA_SIZE);
  const cipher = metadata.toString("utf8", OFF.cipher, OFF.cipher + 32).split("\0")[0];
  if (cipher !== CIPHER) {
    throw new Error(`Unsupported SECO cipher: ${cipher || "unknown"}`);
  }

  const n = metadata.readUInt32BE(OFF.n);
  const r = metadata.readUInt32BE(OFF.r);
  const p = metadata.readUInt32BE(OFF.p);
  if (n < 2 || (n & (n - 1)) !== 0 || n > 1 << 22) {
    throw new Error(`Invalid scrypt N=${n}`);
  }
  if (r < 1 || r > 64 || p < 1 || p > 64) {
    throw new Error(`Invalid scrypt r=${r} p=${p}`);
  }

  // Checksum: sha256(raw metadata || 4-byte length || blob).
  const storedChecksum = bytes.subarray(HEADER_SIZE, metaStart);
  const blobLenOffset = metaStart + METADATA_SIZE;
  const blobLength = bytes.readUInt32BE(blobLenOffset);
  if (blobLenOffset + 4 + blobLength > bytes.length) {
    throw new Error("Exodus SECO blob is truncated");
  }
  const blob = bytes.subarray(blobLenOffset + 4, blobLenOffset + 4 + blobLength);
  const digest = createHash("sha256")
    .update(metadata)
    .update(bytes.subarray(blobLenOffset, blobLenOffset + 4))
    .update(blob)
    .digest();
  if (!digest.equals(storedChecksum)) {
    throw new Error("Exodus SECO checksum mismatch (file corrupted or modified)");
  }

  const memory = 128 * n * r + 128 * r * p;
  return {
    salt: Buffer.from(metadata.subarray(OFF.salt, OFF.salt + 32)),
    n,
    r,
    p,
    blobKeyIv: Buffer.from(metadata.subarray(OFF.blobKeyIv, OFF.blobKeyIv + 12)),
    blobKeyTag: Buffer.from(metadata.subarray(OFF.blobKeyTag, OFF.blobKeyTag + 16)),
    blobKeyCiphertext: Buffer.from(
      metadata.subarray(OFF.blobKeyCiphertext, OFF.blobKeyCiphertext + 32)
    ),
    blobIv: Buffer.from(metadata.subarray(OFF.blobIv, OFF.blobIv + 12)),
    blobTag: Buffer.from(metadata.subarray(OFF.blobTag, OFF.blobTag + 16)),
    blob: Buffer.from(blob),
    maxmem: Math.max(64 * 1024 * 1024, Math.ceil(memory * 1.25) + 1024 * 1024),
  };
}

/** Read the sibling passphrase.json ({"passphrase": "..."}) if present. */
function readStoredPassphrase(dir: string): string | null {
  try {
    const raw = JSON.parse(readFileSync(join(dir, "passphrase.json"), "utf8")) as unknown;
    if (
      raw !== null &&
      typeof raw === "object" &&
      typeof (raw as Record<string, unknown>).passphrase === "string"
    ) {
      return (raw as Record<string, unknown>).passphrase as string;
    }
  } catch {
    // Absent or malformed — the "custom password" path just cracks normally.
  }
  return null;
}

/**
 * Parse a SECO file from a WalletInput:
 *   - a path to seed.seco (sibling passphrase.json picked up when present),
 *   - a path to the exodus.wallet directory (seed.seco read from inside),
 *   - raw bytes of seed.seco.
 */
export function parseExodusSeco(input: WalletInput): ExodusSecoParams {
  if (input.kind === "path") {
    let stat;
    try {
      stat = statSync(input.path);
    } catch {
      throw new Error(`Exodus: cannot read "${input.path}"`);
    }
    if (stat.isDirectory()) {
      const secoPath = join(input.path, "seed.seco");
      return { ...parseSecoBytes(readFileSync(secoPath)), storedPassphrase: readStoredPassphrase(input.path) };
    }
    // File: also look for a sibling passphrase.json.
    const dir = input.path.slice(0, Math.max(input.path.lastIndexOf("/"), 0));
    return { ...parseSecoBytes(readFileSync(input.path)), storedPassphrase: readStoredPassphrase(dir) };
  }
  if (input.kind === "buffer") {
    return { ...parseSecoBytes(input.data), storedPassphrase: null };
  }
  throw new Error("Exodus: SECO parsing needs a file path or buffer, not text");
}