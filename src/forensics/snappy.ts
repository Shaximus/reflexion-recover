// Best-effort Snappy raw-block decompressor.
//
// OFFLINE ONLY. LevelDB stores its value blocks Snappy-compressed. This module
// decodes the *raw* (un-framed) Snappy block format that LevelDB uses — the
// framed `0xff`/`0xfd` container is not decoded and returns null, because
// carving a raw disk image never sees the framing wrapper.
//
// The decoder is intentionally defensive: any malformed / out-of-bounds input
// returns `null` (never throws into the caller), because it is used as a
// best-effort heuristic on untrusted carved fragments. A wrong result is
// harmless — the caller falls back to ASCII-signature carving.
//
// Raw block layout (from the Snappy spec):
//   - 4 bytes little-endian uncompressed length
//   - a sequence of tokens; each token's low 2 bits are the tag:
//       0 (literal): length = ((b >> 2) & 0x3f) + 1 raw bytes copied verbatim
//       1 (copy)  : length = ((b & 0xf) >> 2) + 4; distance = (b & 3) + u16le
//       2 (copy)  : length = 11;  distance = ((b >> 2) & 0x3f) + u16le
//       3 (copy)  : length = 15;  distance = ((b >> 2) & 0x3f) + u16le
//   The 59-length extra-byte literal case is skipped (best-effort).

export function snappyDecompressRaw(data: Buffer): Buffer | null {
  try {
    if (data.length < 4) return null;
    // Framed (container) data starts with 0xff — not used by LevelDB raw blocks.
    if (data[0] === 0xff) return null;

    const uncompressedLen = data.readUInt32LE(0);
    if (uncompressedLen > 0x40000000) return null; // guard absurd lengths
    const out = Buffer.alloc(uncompressedLen);

    let inPos = 4;
    let outPos = 0;

    while (inPos < data.length) {
      const b = data[inPos++];
      if (b === undefined) break;
      const tag = b & 0x3;

      if (tag === 0) {
        // Literal.
        const len = ((b >> 2) & 0x3f) + 1;
        for (let i = 0; i < len; i++) {
          if (inPos >= data.length || outPos >= uncompressedLen) break;
          const v = data[inPos++];
          out[outPos++] = v === undefined ? 0x00 : v;
        }
      } else {
        // Copy.
        let len: number;
        let distance: number;
        if (tag === 1) {
          len = ((b & 0xf) >> 2) + 4;
          distance = (b & 3) + data.readUInt16LE(inPos);
          inPos += 2;
        } else {
          len = tag === 2 ? 11 : 15;
          distance = ((b >> 2) & 0x3f) + data.readUInt16LE(inPos);
          inPos += 2;
        }
        const src = outPos - distance;
        for (let i = 0; i < len; i++) {
          if (outPos >= uncompressedLen) break;
          if (src + i < 0) break;
          const v = out[src + i];
          out[outPos++] = v === undefined ? 0x00 : v;
        }
      }

      if (outPos >= uncompressedLen) break;
    }

    if (outPos === 0) return null;
    return out.subarray(0, outPos);
  } catch {
    return null;
  }
}

/**
 * Try to Snappy-decompress `data`; return the decompressed buffer, or `null`
 * when the input is not a decodable raw block. Purely best-effort.
 */
export function trySnappy(data: Buffer): Buffer | null {
  return snappyDecompressRaw(data);
}
