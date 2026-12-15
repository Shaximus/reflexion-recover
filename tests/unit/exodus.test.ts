// Exodus seed.seco plugin unit tests.
//
// The SECO v0 container layout is pinned from hashcat's tools/exodus2hashcat.py
// (canonical extractor) and the independent 00nx/exodus-decryptor Node
// reference — both agree byte-for-byte (see src/plugins/exodus/vault-parser.ts
// for the offset table). Fixtures are built IN-TEST with that exact layout:
//
//   derivedKey = scrypt(password, salt, N=16384, r=8, p=1, 32)
//   blobKey    = AES-256-GCM(key=derivedKey, iv, ct32, tag)   [32-byte blob key]
//   plaintext  = AES-256-GCM(key=blobKey, iv, blob, tag)
//
// The hashcat m28200 line layout is pinned against hashcat's own ST_HASH
// example hash from src/modules/module_28200.c.
//
// All fixtures are synthetic. OFFLINE ONLY.

import { describe, it, expect, beforeAll, afterAll } from "vitest";
import {
  createCipheriv,
  createHash,
  randomBytes,
  scryptSync,
} from "node:crypto";
import { gzipSync } from "node:zlib";
import { mkdtempSync, mkdirSync, writeFileSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

import { ExodusPlugin } from "../../src/plugins/exodus/plugin.js";
import { parseSecoBytes, SECO_VERSION_TAG } from "../../src/plugins/exodus/vault-parser.js";
import { detectWallet, getPlugin } from "../../src/identify/index.js";

const plugin = new ExodusPlugin();

const TEST_PASSWORD = "Exodus_Synth3tic_2026!";
const TEST_MNEMONIC =
  "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";

// --- Synthetic SECO builder (mirrors exodus2hashcat.py / 00nx layout) ------

const HEADER_SIZE = 224;
const METADATA_SIZE = 256;

interface SecoOptions {
  password: string;
  /** Plaintext seed payload (gets GCM-encrypted under the blob key). */
  plaintext: Buffer;
  /** Wrap the payload in gzip first (00nx/exodus-decryptor layer 1). */
  gzip?: boolean;
  n?: number;
  r?: number;
  p?: number;
}

function buildSeco(opts: SecoOptions): Buffer {
  const { password, n = 1024, r = 8, p = 1 } = opts;
  const salt = randomBytes(32);
  const payload = opts.gzip ? gzipSync(opts.plaintext) : opts.plaintext;

  // scrypt -> blob key -> GCM layers.
  const derivedKey = scryptSync(password, salt, 32, { N: n, r, p, maxmem: 128 * n * r * 4 });
  const blobKey = randomBytes(32);

  const blobKeyIv = randomBytes(12);
  const wrap = createCipheriv("aes-256-gcm", derivedKey, blobKeyIv);
  const blobKeyCt = Buffer.concat([wrap.update(blobKey), wrap.final()]);
  const blobKeyTag = wrap.getAuthTag();

  const blobIv = randomBytes(12);
  const blobCipher = createCipheriv("aes-256-gcm", blobKey, blobIv);
  const blob = Buffer.concat([blobCipher.update(payload), blobCipher.final()]);
  const blobTag = blobCipher.getAuthTag();

  // Header: magic + version 0 + tag; rest zero.
  const header = Buffer.alloc(HEADER_SIZE, 0);
  Buffer.from("SECO", "ascii").copy(header, 0);
  header.writeUInt32BE(0, 4);
  header[12] = SECO_VERSION_TAG.length;
  header.write(SECO_VERSION_TAG, 13, "utf8");

  // Metadata block.
  const metadata = Buffer.alloc(METADATA_SIZE, 0);
  salt.copy(metadata, 0);
  metadata.writeUInt32BE(n, 32);
  metadata.writeUInt32BE(r, 36);
  metadata.writeUInt32BE(p, 40);
  Buffer.from("aes-256-gcm", "ascii").copy(metadata, 44);
  blobKeyIv.copy(metadata, 76);
  blobKeyTag.copy(metadata, 88);
  blobKeyCt.copy(metadata, 104);
  blobIv.copy(metadata, 136);
  blobTag.copy(metadata, 148);

  // Checksum: sha256(raw metadata || blob length || blob).
  const lenBytes = Buffer.alloc(4);
  lenBytes.writeUInt32BE(blob.length, 0);
  const checksum = createHash("sha256")
    .update(metadata)
    .update(lenBytes)
    .update(blob)
    .digest();

  return Buffer.concat([header, checksum, metadata, lenBytes, blob]);
}

let dir: string;
beforeAll(() => {
  dir = mkdtempSync(join(tmpdir(), "exodus-test-"));
});
afterAll(() => {
  rmSync(dir, { recursive: true, force: true });
});

function writeSeco(name: string, bytes: Buffer, passphraseJson?: string): string {
  const file = join(dir, name);
  mkdirSync(join(dir, name, ".."), { recursive: true });
  writeFileSync(file, bytes);
  if (passphraseJson !== undefined) {
    writeFileSync(join(dir, name, "..", "passphrase.json"), passphraseJson);
  }
  return file;
}

describe("Exodus — SECO parse + round-trip", () => {
  it("parses a synthetic SECO file (magic + checksum validation)", () => {
    const bytes = buildSeco({ password: TEST_PASSWORD, plaintext: randomBytes(100) });
    const parsed = parseSecoBytes(bytes);
    expect(parsed.salt).toHaveLength(32);
    expect(parsed.n).toBe(1024);
    expect(parsed.r).toBe(8);
    expect(parsed.p).toBe(1);
    // GCM ciphertext is the same length as the plaintext (the tag is separate).
    expect(parsed.blob).toHaveLength(100);
  });

  it("rejects a corrupted checksum", () => {
    const bytes = buildSeco({ password: TEST_PASSWORD, plaintext: randomBytes(64) });
    bytes[280] = (bytes[280] ?? 0) ^ 0xff; // flip a salt byte (inside the checksummed region)
    expect(() => parseSecoBytes(bytes)).toThrow(/checksum/i);
  });

  it("rejects a non-SECO buffer", () => {
    expect(() => parseSecoBytes(Buffer.from("not a seco file at all..."))).toThrow();
  });

  it("verifies the correct password and rejects wrong ones (fast scrypt N)", () => {
    const file = writeSeco(
      "seed-fast.seco",
      buildSeco({ password: TEST_PASSWORD, plaintext: Buffer.from(TEST_MNEMONIC, "utf8") })
    );
    const params = plugin.parse({ kind: "path", path: file });
    expect(plugin.verify(TEST_PASSWORD, params).found).toBe(true);
    expect(plugin.verify("wrong", params).found).toBe(false);
    expect(plugin.verify("", params).found).toBe(false);
  });

  it("round-trips at PRODUCTION scrypt parameters (N=16384, r=8, p=1 — hashcat m28200)", () => {
    const file = writeSeco(
      "seed-prod.seco",
      buildSeco({
        password: TEST_PASSWORD,
        plaintext: Buffer.from(TEST_MNEMONIC, "utf8"),
        n: 16384,
        r: 8,
        p: 1,
      })
    );
    const params = plugin.parse({ kind: "path", path: file });
    expect(plugin.verify(TEST_PASSWORD, params).found).toBe(true);
    const result = plugin.decrypt(TEST_PASSWORD, params);
    expect(result.mnemonic).toBe(TEST_MNEMONIC);
    expect(result.walletType).toBe("exodus");
    expect(result.raw.found).toBe(true);
    expect(result.raw.payloadLayer).toBe("raw");
  });

  it("decrypts a gzip-wrapped payload (00nx layer 1) and reports the layer", () => {
    const file = writeSeco(
      "seed-gzip.seco",
      buildSeco({
        password: TEST_PASSWORD,
        plaintext: Buffer.from(TEST_MNEMONIC, "utf8"),
        gzip: true,
      })
    );
    const params = plugin.parse({ kind: "path", path: file });
    const result = plugin.decrypt(TEST_PASSWORD, params);
    expect(result.mnemonic).toBe(TEST_MNEMONIC);
    expect(result.raw.payloadLayer).toBe("gzip");
  });

  it("recovers a binary (non-text) seed payload as terminal-only hex", () => {
    const binary = randomBytes(128); // proprietary seed encoding stand-in
    const file = writeSeco(
      "seed-bin.seco",
      buildSeco({ password: TEST_PASSWORD, plaintext: binary })
    );
    const params = plugin.parse({ kind: "path", path: file });
    const result = plugin.decrypt(TEST_PASSWORD, params);
    expect(result.mnemonic).toBeNull();
    expect(result.privateKeys).toHaveLength(1);
    // The hex must decode back to the exact payload bytes.
    expect(Buffer.from(result.privateKeys[0]!, "hex").equals(binary)).toBe(true);
  });

  it("wrong password -> verify false and a found:false decryption result", () => {
    const file = writeSeco(
      "seed-wrong.seco",
      buildSeco({ password: TEST_PASSWORD, plaintext: randomBytes(64) })
    );
    const params = plugin.parse({ kind: "path", path: file });
    expect(plugin.verify("nope", params).found).toBe(false);
    const result = plugin.decrypt("nope", params);
    expect(result.raw.found).toBe(false);
    expect(result.mnemonic).toBeNull();
  });

  it("no-password path: recovers the seed via the sibling passphrase.json", () => {
    // Exodus stores the app passphrase in plaintext beside seed.seco when the
    // user never set a custom password; decrypt() must fall back to it.
    const file = writeSeco(
      "seed-stored/seed.seco",
      buildSeco({ password: "stored-phrase-42", plaintext: Buffer.from(TEST_MNEMONIC, "utf8") }),
      JSON.stringify({ passphrase: "stored-phrase-42" })
    );
    const params = plugin.parse({ kind: "path", path: file });
    // An arbitrary/wrong candidate password still yields the seed via the stored phrase.
    const result = plugin.decrypt("whatever", params);
    expect(result.mnemonic).toBe(TEST_MNEMONIC);
    expect(result.password).toBe("stored-phrase-42");
    expect(result.raw.hasStoredPassphrase).toBe(true);
    // ...and verify() itself stays candidate-pure.
    expect(plugin.verify("whatever", params).found).toBe(false);
    expect(plugin.verify("stored-phrase-42", params).found).toBe(true);
  });

  it("parses a directory input (exodus.wallet) with seed.seco + passphrase.json", () => {
    const walletDir = join(dir, "exodus.wallet");
    mkdirSync(walletDir, { recursive: true });
    writeFileSync(
      join(walletDir, "seed.seco"),
      buildSeco({ password: TEST_PASSWORD, plaintext: Buffer.from(TEST_MNEMONIC, "utf8") })
    );
    writeFileSync(join(walletDir, "passphrase.json"), JSON.stringify({ passphrase: "x" }));
    const params = plugin.parse({ kind: "path", path: walletDir });
    expect(plugin.verify(TEST_PASSWORD, params).found).toBe(true);
  });
});

describe("Exodus — hashcat m28200 line pin", () => {
  // ST_HASH from hashcat src/modules/module_28200.c:
  //   EXODUS:16384:8:1:IYkXZgFETRmFp4wQXyP8XMe3LtuOw8wMdLcBVQ+9YWE=:lq0W9ekN5sC0O7Xw:UD4a6mUUhkTbQtGWitXHZUg0pQ4RHI6W/KUyYE95m3k=:ZuNQckXOtr4r21x+DT1zpQ==
  const HASHCAT_ST_HASH =
    "EXODUS:16384:8:1:IYkXZgFETRmFp4wQXyP8XMe3LtuOw8wMdLcBVQ+9YWE=:lq0W9ekN5sC0O7Xw:UD4a6mUUhkTbQtGWitXHZUg0pQ4RHI6W/KUyYE95m3k=:ZuNQckXOtr4r21x+DT1zpQ==";

  it("hashcat's ST_HASH matches the 8-token layout we emit", () => {
    const tokens = HASHCAT_ST_HASH.split(":");
    expect(tokens).toHaveLength(8);
    expect(tokens[0]).toBe("EXODUS");
    expect(tokens[1]).toBe("16384"); // N
    expect(tokens[2]).toBe("8"); // r
    expect(tokens[3]).toBe("1"); // p
    // Field sizes pinned by module_28200.c's tokenizer: salt 44 b64 chars (32B),
    // iv 16 (12B), data 44 (32B), tag 24 (16B incl. padding).
    expect(Buffer.from(tokens[4]!, "base64")).toHaveLength(32);
    expect(Buffer.from(tokens[5]!, "base64")).toHaveLength(12);
    expect(Buffer.from(tokens[6]!, "base64")).toHaveLength(32);
    expect(Buffer.from(tokens[7]!, "base64")).toHaveLength(16);
  });

  it("our hashcatLine has exactly the exodus2hashcat.py layout", () => {
    const file = writeSeco(
      "seed-hc.seco",
      buildSeco({ password: TEST_PASSWORD, plaintext: randomBytes(64) })
    );
    const params = plugin.parse({ kind: "path", path: file });
    const hc = plugin.hashcatLine?.(params);
    expect(hc).not.toBeNull();
    expect(hc!.mode).toBe(28200);
    const tokens = hc!.line.split(":");
    expect(tokens).toHaveLength(8);
    expect(tokens[0]).toBe("EXODUS");
    expect(/^\d+$/.test(tokens[1]!)).toBe(true);
    expect(/^\d+$/.test(tokens[2]!)).toBe(true);
    expect(/^\d+$/.test(tokens[3]!)).toBe(true);
    // Each base64 field round-trips to the parsed metadata buffers.
    const parsed = parseSecoBytes(readFileSync(file));
    expect(Buffer.from(tokens[4]!, "base64").equals(parsed.salt)).toBe(true);
    expect(Buffer.from(tokens[5]!, "base64").equals(parsed.blobKeyIv)).toBe(true);
    expect(Buffer.from(tokens[6]!, "base64").equals(parsed.blobKeyCiphertext)).toBe(true);
    expect(Buffer.from(tokens[7]!, "base64").equals(parsed.blobKeyTag)).toBe(true);
  });
});

describe("Exodus — detection", () => {
  it("detects a seed.seco file by its SECO magic", () => {
    const file = writeSeco(
      "seed-detect.seco",
      buildSeco({ password: TEST_PASSWORD, plaintext: randomBytes(32) })
    );
    const detection = detectWallet({ kind: "path", path: file });
    expect(detection.type).toBe("exodus");
    expect(detection.confidence).toBeGreaterThanOrEqual(0.8);
    expect(detection.version).toBe(SECO_VERSION_TAG);
  });

  it("is registered in the plugin registry", () => {
    expect(getPlugin("exodus").displayName).toContain("Exodus");
  });
});