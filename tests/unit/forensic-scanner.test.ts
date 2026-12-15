// Tests for the plaintext forensic scanners (task E): mnemonic-scanner.ts and
// key-scanner.ts, plus the carver's plaintext pass integration.
//
// OFFLINE ONLY. No fixtures on disk: every buffer is built inline. The oracle
// 12-word mnemonic and the key=1 WIFs are hardcoded well-known values; the
// 24-word phrase is derived deterministically from a fixed 32-byte entropy via
// bip39.entropyToMnemonic, so it needs no fixture file either.
//
// Proved (brief E4, cases 1-7):
//   1. a plaintext 12-word mnemonic is found at the exact byte offset with
//      checksumValid true;
//   2. NUL-separated words (memory-dump style) are detected;
//   3. a 24-word mnemonic yields EXACTLY ONE 24-word hit (the greedy
//      longest-first non-overlapping dedup policy suppresses the two embedded
//      12-word windows);
//   4. 12 wordlist words that fail the BIP-39 checksum report checksumValid
//      false;
//   5. WIF keys (51-char uncompressed, 52-char compressed) are detected and
//      marked valid;
//   6. bare 64-hex keys and 0x-prefixed keys are detected (valid range check);
//   7. a 64-hex SHA-256-style value OUTSIDE the secp256k1 range reports
//      valid false.

import { describe, it, expect } from "vitest";
import { mkdtempSync, rmSync, readFileSync } from "node:fs";
import { writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { entropyToMnemonic, validateMnemonic, wordlists } from "bip39";

import { scanForMnemonics } from "../../src/forensics/mnemonic-scanner.js";
import { scanForPrivateKeys } from "../../src/forensics/key-scanner.js";
import { carveWalletsFromImage } from "../../src/forensics/carver.js";

// The brief's oracle 12-word mnemonic (checksumValid true).
const ORACLE_12 =
  "fortune balcony kiss bottom dream obey repair legal actress hurdle offer dry";

// Well-known key=1 mainnet WIFs (Base58Check of 0x80 || key, ± 0x01 flag).
const WIF_UNCOMPRESSED = "5HpHagT65TZzG1PH3CSu63k8DbpvD8s5ip4nEB3kEsreAnchuDf"; // 51
const WIF_COMPRESSED = "KwDiBf89QgGbjEhKnhXJuH7LrciVrZi3qYjgd9M7rFU73sVHnoWn"; // 52

// A deterministic, checksum-valid 24-word mnemonic (32-byte entropy = ...0001).
const ORACLE_24 = entropyToMnemonic(
  Buffer.from("0000000000000000000000000000000000000000000000000000000000000001", "hex")
);

describe("scanForMnemonics", () => {
  it("1) finds a plaintext 12-word mnemonic at the exact byte offset", () => {
    const buf = Buffer.from(
      `some garbage ${ORACLE_12} more garbage`,
      "utf8"
    );
    const expectedOffset = Buffer.byteLength("some garbage ", "utf8");

    const hits = scanForMnemonics(buf);

    expect(hits).toHaveLength(1);
    expect(hits[0]!.offset).toBe(expectedOffset);
    expect(hits[0]!.wordCount).toBe(12);
    expect(hits[0]!.phrase).toBe(ORACLE_12);
    expect(hits[0]!.checksumValid).toBe(true);
  });

  it("2) detects a NUL-separated mnemonic (memory-dump style)", () => {
    const words = ORACLE_12.split(" ");
    const buf = Buffer.concat([
      Buffer.from("some garbage "),
      Buffer.from(words.join("\0"), "utf8"),
      Buffer.from(" trailing garbage"),
    ]);
    const expectedOffset = Buffer.byteLength("some garbage ", "utf8");

    const hits = scanForMnemonics(buf);

    expect(hits).toHaveLength(1);
    expect(hits[0]!.offset).toBe(expectedOffset);
    expect(hits[0]!.phrase).toBe(ORACLE_12);
    expect(hits[0]!.checksumValid).toBe(true);
  });

  it("3) reports a 24-word mnemonic exactly once (dedup pins the policy)", () => {
    const buf = Buffer.from(`noise ${ORACLE_24} noise`, "utf8");
    const expectedOffset = Buffer.byteLength("noise ", "utf8");

    const hits = scanForMnemonics(buf);

    // Checksum-guided, longest-valid-first, non-overlapping: ONE 24-word hit.
    // The two embedded 12-word windows are suppressed — not reported with
    // checksumValid false, not reported at all.
    expect(hits).toHaveLength(1);
    expect(hits[0]!.offset).toBe(expectedOffset);
    expect(hits[0]!.wordCount).toBe(24);
    expect(hits[0]!.phrase).toBe(ORACLE_24);
    expect(hits[0]!.checksumValid).toBe(true);
  });

  it("4) reports checksumValid false for 12 wordlist words that fail the checksum", () => {
    const english = wordlists.english;
    expect(english).toBeDefined();
    const words = english!.slice(0, 12).join(" ");
    expect(validateMnemonic(words)).toBe(false); // sanity: the fixture is really invalid
    const buf = Buffer.from(`xx ${words} yy`, "utf8");

    const hits = scanForMnemonics(buf);

    expect(hits).toHaveLength(1);
    expect(hits[0]!.wordCount).toBe(12);
    expect(hits[0]!.checksumValid).toBe(false);
  });
});

describe("scanForPrivateKeys", () => {
  it("5) detects embedded WIF keys and marks them valid", () => {
    const buf = Buffer.from(
      `\0${WIF_UNCOMPRESSED}\0${WIF_COMPRESSED}\0`,
      "utf8"
    );

    const hits = scanForPrivateKeys(buf);

    expect(hits).toHaveLength(2);
    const unc = hits.find((h) => h.key === WIF_UNCOMPRESSED);
    const cmp = hits.find((h) => h.key === WIF_COMPRESSED);
    expect(unc).toBeDefined();
    expect(unc!.format).toBe("wif");
    expect(unc!.offset).toBe(1);
    expect(unc!.valid).toBe(true);
    expect(cmp).toBeDefined();
    expect(cmp!.format).toBe("wif");
    expect(cmp!.offset).toBe(53); // 1 + 51 + 1 NUL
    expect(cmp!.valid).toBe(true);
  });

  it("6) detects bare and 0x-prefixed 64-hex keys (lowercase-normalized, range-checked)", () => {
    // In secp256k1 range: 32 × 0xab.
    const keyHex = "ab".repeat(32);
    const buf = Buffer.from(
      `pad ${keyHex} pad 0x${keyHex.toUpperCase()} end`,
      "utf8"
    );
    const bareOffset = Buffer.byteLength("pad ", "utf8");
    // The hex-prefixed hit's offset is the '0' of the `0x` prefix (the string
    // above ends just past the 'x').
    const prefixedOffset = Buffer.byteLength(`pad ${keyHex} pad 0x`, "utf8") - 2;

    const hits = scanForPrivateKeys(buf);
    // The 0x-prefixed key must NOT also be reported as a bare hex hit.
    expect(hits).toHaveLength(2);

    const bare = hits.find((h) => h.format === "hex");
    expect(bare).toBeDefined();
    expect(bare!.offset).toBe(bareOffset);
    expect(bare!.key).toBe(keyHex);
    expect(bare!.valid).toBe(true);

    const prefixed = hits.find((h) => h.format === "hex-prefixed");
    expect(prefixed).toBeDefined();
    expect(prefixed!.offset).toBe(prefixedOffset);
    expect(prefixed!.key).toBe(keyHex); // normalized to lowercase
    expect(prefixed!.valid).toBe(true);
  });

  it("7) marks a 64-hex value outside the secp256k1 range as valid false (SHA-256-style false positive)", () => {
    // The secp256k1 group order n itself: valid keys are 1..n-1, so n is out
    // of range. (A real SHA-256 hash is < n with overwhelming probability —
    // which is why hex hits carry the valid flag for the caller to filter.)
    const nHex = "fffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141";
    const buf = Buffer.from(`hash ${nHex} end`, "utf8");

    const hits = scanForPrivateKeys(buf);

    expect(hits).toHaveLength(1);
    expect(hits[0]!.format).toBe("hex");
    expect(hits[0]!.key).toBe(nHex);
    expect(hits[0]!.valid).toBe(false);
  });
});

describe("carver plaintext pass (E3 integration)", () => {
  it("writes mnemonic and valid-key artifacts and records them in CarveResult", async () => {
    const keyHex = "cd".repeat(32);
    const image = Buffer.concat([
      Buffer.from("garbage prefix "),
      Buffer.from(ORACLE_12, "utf8"),
      Buffer.from(" middle "),
      Buffer.from(WIF_COMPRESSED, "utf8"),
      Buffer.from(" tail "),
      Buffer.from(keyHex, "utf8"),
      Buffer.from(" trailer"),
    ]);

    const dir = mkdtempSync(join(tmpdir(), "task-e-carve-"));
    try {
      const imagePath = join(dir, "image.bin");
      const outDir = join(dir, "out");
      await writeFile(imagePath, image);

      const result = await carveWalletsFromImage(imagePath, outDir);

      // The oracle mnemonic (12 words, checksum valid) was written.
      expect(result.mnemonics).toHaveLength(1);
      const m = result.mnemonics[0]!;
      expect(m.wordCount).toBe(12);
      expect(m.checksumValid).toBe(true);
      expect(m.filename).toBe(
        `mnemonic-${String(m.offset).padStart(12, "0")}-12w.txt`
      );
      expect(readFileSync(m.path, "utf8")).toBe(ORACLE_12);

      // Both valid keys were written (WIF + bare hex); file contents are the keys.
      const keyFiles = result.keys.map((k) => readFileSync(k.path, "utf8")).sort();
      expect(result.keys).toHaveLength(2);
      expect(keyFiles).toContain(WIF_COMPRESSED);
      expect(keyFiles).toContain(keyHex);
      for (const k of result.keys) {
        expect(k.filename).toMatch(/^privkey-\d{12}-(wif|hex|hex-prefixed)\.txt$/);
      }

      // Wallet-fragment candidates still work alongside (none expected here,
      // and the result shape is unchanged for them).
      expect(result.candidates).toEqual([]);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });
});