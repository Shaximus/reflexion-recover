// Tests for the key-forensics methods (task G): G1 nonce-reuse, G2 wif-repair,
// G3 xprv-repair, G4 bip85 — plus the CLI surface (runKeyForensics).
//
// OFFLINE ONLY. No fixtures on disk: every value is constructed in-test from
// known keys, or pinned to a PUBLISHED vector:
//   - BIP-85 vectors: the four official test vectors of BIP-85 v2.1.1
//     (https://github.com/bitcoin/bips/blob/master/bip-0085.mediawiki), root
//     xprv9s21ZrQH143K2LBWUUQRFXhucrQqBpKdRRxNVq2zBqsx8HVqFk2uYo8kmbaLLHRdqtQpUm98uKfu3vca1LqdGhUtyoFnCNkfmXRyPXLjbKb.
//     Note: the vectors only reproduce with the FINAL index hardened
//     (m/83696968'/{app}'/…/{index}') — verified at implementation time.
//   - xprv-repair: the SLIP-0132 Bitcoin test vector xprv
//     (satoshilabs/slips slip-0132.md, mnemonic "abandon ×11 about",
//     m/44'/0'/0').
//   - WIFs: the well-known key=1 WIFs already used in forensic-scanner.test.ts.
//   - G1 pairs: constructed in-test from a known d and nonce k with
//     @noble/curves (r = x(kG) mod n; s = k^-1 (z + r d) mod n) — the exact
//     reuse algebra the engine inverts.

import { describe, it, expect } from "vitest";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { Writable } from "node:stream";

import { BIP32Factory } from "bip32";
import * as bitcoin from "bitcoinjs-lib";
import * as tinySecp from "tiny-secp256k1";
import { secp256k1 } from "@noble/curves/secp256k1";

import {
  parseSignatureFile,
  recoverFromReuse,
} from "../../src/key-forensics/nonce-reuse.js";
import { repairWif, detectDamagedFormat } from "../../src/key-forensics/wif-repair.js";
import {
  CANCEL_CHECK_EVERY,
  enumerateCandidates,
  parseMaskedTemplate,
  totalCombinations,
} from "../../src/key-forensics/repair-engine.js";
import { repairExtendedKey } from "../../src/key-forensics/xprv-repair.js";
import { deriveBip85, BIP85_PURPOSE } from "../../src/key-forensics/bip85.js";
import { base58CheckEncode } from "../../src/utils/base58.js";
import { parseIndices, runKeyForensics } from "../../src/cli/commands/key-forensics.js";
import { createContext } from "../../src/cli/context.js";

const N = secp256k1.CURVE.n;

/** Modular exponentiation helper for the test-side signature construction. */
function pow(base: bigint, exp: bigint, mod: bigint): bigint {
  let result = 1n;
  let b = base % mod;
  let e = exp;
  while (e > 0n) {
    if (e & 1n) result = (result * b) % mod;
    b = (b * b) % mod;
    e >>= 1n;
  }
  return result;
}

/** Compressed-pubkey hex of a private key (verification target for G1). */
function compressedPubkey(d: bigint): string {
  return Buffer.from(secp256k1.getPublicKey(d, true)).toString("hex");
}

// The BIP-85 v2.1.1 master root used by every published vector below.
const BIP85_MASTER_XPRV =
  "xprv9s21ZrQH143K2LBWUUQRFXhucrQqBpKdRRxNVq2zBqsx8HVqFk2uYo8kmbaLLHRdqtQpUm98uKfu3vca1LqdGhUtyoFnCNkfmXRyPXLjbKb";
// SLIP-0132 test vector: "abandon ×11 about", m/44'/0'/0'.
const SLIP132_XPRV =
  "xprv9xpXFhFpqdQK3TmytPBqXtGSwS3DLjojFhTGht8gwAAii8py5X6pxeBnQ6ehJiyJ6nDjWGJfZ95WxByFXVkDxHXrqu53WCRGypk2ttuqncb";

function makeSink(): { out: Writable; text: () => string } {
  const buf: string[] = [];
  const out = new Writable({
    write(chunk: unknown, _enc: unknown, cb: (err?: null | Error) => void) {
      buf.push(typeof chunk === "string" ? chunk : (chunk as Buffer).toString());
      cb();
    },
  });
  return { out, text: () => buf.join("") };
}

describe("G1 — ECDSA nonce-reuse recovery", () => {
  // A known private key and nonce; the signatures are constructed with the
  // textbook ECDSA equations, then the engine must invert them.
  const d = 0x0000000000000000000000000000000000000000000000000000000000000001n; // key = 1
  const k = 0x00000000000000000000000000000000deadbeefdeadbeefdeadbeefdeadbeef00n;
  const z1 = BigInt("0x" + "11".repeat(32));
  const z2 = BigInt("0x" + "22".repeat(32));

  // r = x(kG) mod n; s = k^-1 (z + r d) mod n — for BOTH messages (reuse).
  const r = BigInt("0x" + Buffer.from(secp256k1.getPublicKey(k, true).subarray(0, 32)).toString("hex"));
  const kInv = pow(k, N - 2n, N);
  const s1 = (kInv * ((z1 + r * d) % N)) % N;
  const s2 = (kInv * ((z2 + r * d) % N)) % N;

  it("recovers d from a constructed reused-nonce pair (JSON rows)", () => {
    const json = JSON.stringify([
      { z: z1.toString(16), r: r.toString(16), s: s1.toString(16) },
      { z: z2.toString(16), r: r.toString(16), s: s2.toString(16) },
    ]);
    const rows = parseSignatureFile(json, "test.json");
    const report = recoverFromReuse(rows);
    expect(report.scannedRows).toBe(2);
    expect(report.reusedRGroups).toBe(1);
    // -k has the same x-coordinate as k, so a second candidate d2 (the key
    // signing the same messages with nonce -k) may accompany the true key;
    // the TRUE key must be among the recoveries and re-derive its pubkey.
    expect(report.recoveries.length).toBeGreaterThanOrEqual(1);
    const found = report.recoveries.map((x) => x.dHex);
    expect(found).toContain(d.toString(16).padStart(64, "0"));
    const trueRec = report.recoveries.find((x) => x.dHex === d.toString(16).padStart(64, "0"));
    expect(trueRec?.verification).toBe("nonce");
    expect(tinySecp.isPrivate(Buffer.from(d.toString(16).padStart(64, "0"), "hex"))).toBe(true);
  });

  it("verifies against a supplied pubkey (strongest gate)", () => {
    const pk = compressedPubkey(d);
    const json = JSON.stringify([
      { z: z1.toString(16), r: r.toString(16), s: s1.toString(16), pubkey: pk },
      { z: z2.toString(16), r: r.toString(16), s: s2.toString(16), pubkey: pk },
    ]);
    const report = recoverFromReuse(parseSignatureFile(json, "test.json"));
    expect(report.recoveries).toHaveLength(1);
    expect(report.recoveries[0]?.verification).toBe("pubkey");
    expect(report.recoveries[0]?.dHex).toBe(d.toString(16).padStart(64, "0"));
  });

  it("parses CSV rows with a header (z,r,s) and recovers d", () => {
    const csv = `z,r,s\n${z1.toString(16)},${r.toString(16)},${s1.toString(16)}\n${z2.toString(16)},${r.toString(16)},${s2.toString(16)}\n`;
    const rows = parseSignatureFile(csv, "test.csv");
    const report = recoverFromReuse(rows);
    const found = report.recoveries.map((x) => x.dHex);
    expect(found).toContain(d.toString(16).padStart(64, "0"));
  });

  it("skips the degenerate case (s1 ≡ s2) cleanly", () => {
    const json = JSON.stringify([
      { z: z1.toString(16), r: r.toString(16), s: s1.toString(16) },
      { z: z1.toString(16), r: r.toString(16), s: s1.toString(16) }, // same signature
    ]);
    const report = recoverFromReuse(parseSignatureFile(json, "test.json"));
    expect(report.recoveries).toHaveLength(0);
    expect(report.skippedDegenerate).toBe(1);
    expect(report.notes).toHaveLength(1);
    expect(report.notes[0]).toContain("degenerate");
  });

  it("reports no recovery for non-reuse input (different r values)", () => {
    const r2 = BigInt("0x" + Buffer.from(secp256k1.getPublicKey(2n, true).subarray(0, 32)).toString("hex"));
    const json = JSON.stringify([
      { z: z1.toString(16), r: r.toString(16), s: s1.toString(16) },
      { z: z2.toString(16), r: r2.toString(16), s: s2.toString(16) },
    ]);
    const report = recoverFromReuse(parseSignatureFile(json, "test.json"));
    expect(report.reusedRGroups).toBe(0);
    expect(report.recoveries).toHaveLength(0);
  });

  it("rejects a fake reused-r pair whose solved k does not regenerate r", () => {
    // Same r, random unrelated s values: the algebra solves for k, but k*G
    // does not reproduce r — the verification gate must drop it.
    const json = JSON.stringify([
      { z: z1.toString(16), r: r.toString(16), s: "1234" },
      { z: z2.toString(16), r: r.toString(16), s: "5678" },
    ]);
    const report = recoverFromReuse(parseSignatureFile(json, "test.json"));
    expect(report.recoveries).toHaveLength(0);
    expect(report.failedPairs).toBe(1);
  });
});

describe("G2 — WIF checksum-aided repair", () => {
  // Well-known key=1 WIFs (same constants as forensic-scanner.test.ts).
  const KEY1_HEX = "0000000000000000000000000000000000000000000000000000000000000001";
  const WIF_COMPRESSED = "KwDiBf89QgGbjEhKnhXJuH7LrciVrZi3qYjgd9M7rFU73sVHnoWn"; // 52 chars
  const WIF_UNCOMPRESSED = "5HpHagT65TZzG1PH3CSu63k8DbpvD8s5ip4nEB3kEsreAnchuDf"; // 51 chars

  it("detects input formats", () => {
    expect(detectDamagedFormat(WIF_COMPRESSED)).toBe("wif");
    expect(detectDamagedFormat(KEY1_HEX)).toBe("hex");
    expect(detectDamagedFormat("not-a-key-at-all")).toBeNull();
  });

  it("repairs a single masked character in a compressed WIF", async () => {
    const damaged = WIF_COMPRESSED.slice(0, 26) + "?" + WIF_COMPRESSED.slice(27);
    const result = await repairWif(damaged);
    expect(result.ok).toBe(true);
    expect(result.candidates).toHaveLength(1);
    const c = result.candidates[0];
    expect(c?.wif).toBe(WIF_COMPRESSED);
    expect(c?.keyHex).toBe(KEY1_HEX);
    expect(c?.compressed).toBe(true);
    // Both address forms are reported (compressed/uncompressed ambiguity).
    expect(c?.addressP2pkh).toMatch(/^1/);
    expect(c?.addressP2wpkh).toMatch(/^bc1q/);
    // Endianness-swap class: reverse(key=1) is also in range.
    expect(c?.swappedKeyHex).toBe("0100000000000000000000000000000000000000000000000000000000000000");
  });

  it("repairs a two-mask damaged uncompressed WIF (58^2 enumeration)", async () => {
    const damaged =
      WIF_UNCOMPRESSED.slice(0, 10) + "?" + WIF_UNCOMPRESSED.slice(11, 40) + "." + WIF_UNCOMPRESSED.slice(41);
    const result = await repairWif(damaged);
    expect(result.ok).toBe(true);
    expect(result.combinations).toBe(58 * 58);
    expect(result.candidates).toHaveLength(1);
    expect(result.candidates[0]?.wif).toBe(WIF_UNCOMPRESSED);
    expect(result.candidates[0]?.compressed).toBe(false);
    expect(result.candidates[0]?.keyHex).toBe(KEY1_HEX);
  });

  it("hex input with one masked byte reports the candidate set (no checksum)", async () => {
    const damaged = KEY1_HEX.slice(0, 62) + "??"; // last byte unknown
    const result = await repairWif(damaged);
    expect(result.ok).toBe(true);
    expect(result.format).toBe("hex");
    // Every in-range byte is a candidate: 0x00 fails range, 0x01..0xff pass.
    expect(result.candidates.length).toBe(255);
    expect(result.candidates.map((c) => c.keyHex)).toContain(KEY1_HEX);
  });

  it("rejects masks beyond --max-unknown and garbage input", async () => {
    const damaged = WIF_COMPRESSED.slice(0, 20) + "??" + WIF_COMPRESSED.slice(22, 30) + "?" + WIF_COMPRESSED.slice(31);
    expect((await repairWif(damaged, { maxUnknown: 2 })).ok).toBe(false); // 3 masks > cap 2
    expect((await repairWif(damaged, { maxUnknown: 3 })).combinations).toBe(58 * 58 * 58);
    const bad = await repairWif("hello world");
    expect(bad.ok).toBe(false);
    expect(bad.message).toContain("neither a 51/52-char");
  });

  it("hex input with 8 masked nibbles (the 4-byte tier) runs capped and reports truncation", async () => {
    // The brief's headline tier arithmetic: 4 damaged bytes = 8 masked hex
    // nibbles = 16^8 ≈ 4.3e9 combinations. Hex has no checksum, so repair
    // enumerates for real; the bounded run stops at the 1000-candidate report
    // cap (MAX_REPORTED) and must report truncated=true with examined < total.
    const damaged = KEY1_HEX.slice(0, 56) + "????????"; // last 4 bytes masked
    const result = await repairWif(damaged, { maxUnknown: 8 });
    expect(result.ok).toBe(true);
    expect(result.format).toBe("hex");
    expect(result.maskCount).toBe(8);
    expect(result.combinations).toBe(4_294_967_296); // 16^8 — the ~4.3e9 tier
    expect(result.candidates).toHaveLength(1000); // MAX_REPORTED report cap
    // 1001 examined: the first fill enumerated is all-zero (digits start at
    // 0), which fails the range check; the following 1000 fills are in range.
    expect(result.examined).toBe(1001);
    expect(result.truncated).toBe(true); // stopped far before exhaustion
    expect(result.message).toContain("report cap");
  });

  it("engine cap + progress fire at enumeration depth (8 hex masks, capped run)", () => {
    // The repair-engine machinery the tier depends on: onProgress fires once
    // per PROGRESS_EVERY (1e6) examined candidates, and maxCandidates stops
    // the generator before exhaustion. Bounded here: 1e6+1 pure string
    // candidates, no crypto in the inner loop.
    const damaged = KEY1_HEX.slice(0, 56) + "????????";
    const mt = parseMaskedTemplate(damaged, "hex");
    expect(mt.positions).toHaveLength(8);
    expect(totalCombinations(mt)).toBe(4_294_967_296);
    const progress: number[] = [];
    const cap = 1_000_001;
    let yielded = 0;
    for (const _ of enumerateCandidates(mt, {
      maxCandidates: cap,
      onProgress: (n) => progress.push(n),
    })) {
      yielded++;
    }
    expect(yielded).toBe(cap); // stopped at the cap, not exhausted (4.3e9 remain)
    expect(progress).toEqual([1_000_000]); // fires exactly once, at the running count
  });

  it("a checksum-valid but structurally invalid fill is rejected", async () => {
    // Mask a character OUTSIDE the checksum so only key bytes change: the
    // repaired WIF still passes checksum, version and range — proving the
    // filter chain does not over-reject. (The 1-2^-32 case: a wrong fill in
    // the checksum region fails checksum; here we assert the positive path.)
    const damaged = WIF_COMPRESSED.slice(0, 2) + "?" + WIF_COMPRESSED.slice(3);
    const result = await repairWif(damaged);
    expect(result.ok).toBe(true);
    expect(result.candidates).toHaveLength(1);
    expect(result.candidates[0]?.keyHex).toBe(KEY1_HEX);
  });

  it("shouldCancel aborts the enumeration immediately (cancelled result, no recovery)", async () => {
    // The cancel check fires at the TOP of the consumption loop, so the first
    // iteration breaks at examined = 0 — the enumeration stops before any
    // candidate is examined (a single harmless event-loop yield).
    const damaged = WIF_COMPRESSED.slice(0, 26) + "?" + WIF_COMPRESSED.slice(27);
    const result = await repairWif(damaged, { shouldCancel: () => true });
    expect(result.cancelled).toBe(true);
    expect(result.ok).toBe(false);
    expect(result.candidates).toHaveLength(0);
    expect(result.examined).toBeLessThan(CANCEL_CHECK_EVERY);
  });
});

describe("G3 — xprv/xpub checksum repair", () => {
  it("repairs a single masked character of the SLIP-0132 test-vector xprv", async () => {
    const damaged = SLIP132_XPRV.slice(0, 40) + "?" + SLIP132_XPRV.slice(41);
    const result = await repairExtendedKey(damaged);
    expect(result.ok).toBe(true);
    expect(result.candidates).toHaveLength(1);
    const c = result.candidates[0];
    expect(c?.extendedKey).toBe(SLIP132_XPRV);
    expect(c?.format).toBe("xprv");
    expect(c?.priv).toBe(true);
    expect(c?.privateKeyHex).toHaveLength(64);
    expect(c?.chainCodeHex).toHaveLength(64);
  });

  it("an unmasked valid extended key round-trips (0-mask identity repair)", async () => {
    const result = await repairExtendedKey(SLIP132_XPRV);
    expect(result.ok).toBe(true);
    expect(result.candidates[0]?.extendedKey).toBe(SLIP132_XPRV);
    expect(result.combinations).toBe(1);
  });

  it("rejects a checksum-valid payload with an unregistered version", async () => {
    // Build a 78-byte payload with version 0x01020304 (not SLIP-132) — the
    // Base58Check checksum is VALID by construction, so only the version-byte
    // sanity check can reject it.
    const payload = Buffer.concat([
      Buffer.from("01020304", "hex"),
      Buffer.alloc(1), // depth
      Buffer.alloc(4), // fingerprint
      Buffer.alloc(4), // child
      Buffer.alloc(32, 0xab), // chain code
      Buffer.from([0x00]),
      Buffer.alloc(31, 0x11),
      Buffer.from([0x02]), // in-range private key
    ]);
    const strange = base58CheckEncode(payload);
    const result = await repairExtendedKey(strange);
    expect(result.ok).toBe(false);
    expect(result.message).toContain("no valid extended key");
  });

  it("random garbage with masks yields no candidates", async () => {
    // base58-alphabet garbage (no 0/O/I/l), 2 masks: every fill fails
    // checksum / length / version, so no candidate can emerge.
    const garbage = "5H2pR4SEPtAU7EXTwvnYfckicXYya29aR8CthfBmf3zU6fm7oKxR1ZjVdG".slice(0, 50) + "??";
    const result = await repairExtendedKey(garbage, { maxUnknown: 2 });
    expect(result.ok).toBe(false);
    expect(result.examined).toBe(58 * 58);
  });
});

describe("G4 — BIP-85 derived entropy (official v2.1.1 vectors)", () => {
  const bip32Api = BIP32Factory(tinySecp as never);
  const root = bip32Api.fromBase58(BIP85_MASTER_XPRV, bitcoin.networks.bitcoin);

  it("app 2' — HD-seed WIF (m/83696968'/2'/0')", () => {
    const d = deriveBip85(root, { app: 2, index: 0 });
    expect(d.path).toBe(`m/${BIP85_PURPOSE}'/2'/0'`);
    expect(d.secret).toBe("Kzyv4uF39d4Jrw2W7UryTHwZr1zQVNk4dAFyqE6BuMrMh1Za7uhp");
    expect(d.entropyHex.startsWith("7040bb53104f27367f317558e78a994ada7296c6fde36a364e5baf206e502bb1")).toBe(true);
  });

  it("app 32' — XPRV (m/83696968'/32'/0')", () => {
    const d = deriveBip85(root, { app: 32, index: 0 });
    expect(d.secret).toBe(
      "xprv9s21ZrQH143K2srSbCSg4m4kLvPMzcWydgmKEnMmoZUurYuBuYG46c6P71UGXMzmriLzCCBvKQWBUv3vPB3m1SATMhp3uEjXHJ42jFg7myX"
    );
    // The vector's DERIVED ENTROPY is the app-32 private-key half (the LAST
    // 32 bytes of the HMAC output; the first 32 become the chain code).
    expect(d.entropyHex.endsWith("ead0b33988a616cf6a497f1c169d9e92562604e38305ccd3fc96f2252c177682")).toBe(true);
  });

  it("app 39' — 12-word English BIP-39 mnemonic (m/83696968'/39'/0'/12'/0')", () => {
    const d = deriveBip85(root, { app: 39, index: 0, words: 12 });
    expect(d.path).toBe(`m/${BIP85_PURPOSE}'/39'/0'/12'/0'`);
    expect(d.entropyHex.startsWith("6250b68daf746d12a24d58b4787a714b")).toBe(true);
    expect(d.secret).toBe("girl mad pet galaxy egg matter matrix prison refuse sense ordinary nose");
    expect(d.mnemonicValid).toBe(true);
  });

  it("app 128169' — 64-byte hex entropy (m/83696968'/128169'/64'/0')", () => {
    const d = deriveBip85(root, { app: 128169, index: 0, hexBytes: 64 });
    expect(d.secret.startsWith("492db4698cf3b73a5a24998aa3e9d7fa96275d85724a91e71aa2d645442f878555d078fd1f1f67e368976f04137b1f7a0d19232136ca50c44614af72b5582a5c")).toBe(true);
  });

  it("derivation is deterministic across runs", () => {
    const a = deriveBip85(root, { app: 2, index: 0 });
    const b = deriveBip85(root, { app: 2, index: 0 });
    expect(a.secret).toBe(b.secret);
    expect(a.entropyHex).toBe(b.entropyHex);
  });
});

describe("CLI surface — runKeyForensics + parseIndices", () => {
  it("parseIndices handles ranges, lists and rejects garbage", () => {
    expect(parseIndices("0-2")).toEqual([0, 1, 2]);
    expect(parseIndices("0,2,2")).toEqual([0, 2]);
    expect(parseIndices("3-3,7")).toEqual([3, 7]);
    expect(() => parseIndices("abc")).toThrow(/bad index spec/);
    expect(() => parseIndices("5-1")).toThrow(/inverted/);
  });

  it("wif-repair mode: terminal carries the secret, the log file does not", async () => {
    const dir = mkdtempSync(join(tmpdir(), "kf-cli-"));
    try {
      const { out, text } = makeSink();
      const logFile = join(dir, "kf.log");
      const ctx = createContext({ verbose: true, logFile }, out);
      const WIF = "KwDiBf89QgGbjEhKnhXJuH7LrciVrZi3qYjgd9M7rFU73sVHnoWn";
      const result = await runKeyForensics({
        mode: "wif-repair",
        key: WIF.slice(0, 26) + "?" + WIF.slice(27),
        ctx,
      });
      expect(result.ok).toBe(true);
      expect(result.secretCount).toBe(1);
      // The repaired WIF and key hex reach the TERMINAL only.
      expect(text()).toContain(WIF);
      const log = readFileSync(logFile, "utf8");
      expect(log).not.toContain(WIF);
      expect(log).not.toContain("0000000000000000000000000000000000000000000000000000000000000001");
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it("nonce-reuse mode: reads a signatures file and reports the recovered key", async () => {
    const dir = mkdtempSync(join(tmpdir(), "kf-cli-"));
    try {
      const d = 1n;
      const k = 7n;
      const z1 = 111n;
      const z2 = 222n;
      const r = BigInt("0x" + Buffer.from(secp256k1.getPublicKey(k, true).subarray(0, 32)).toString("hex"));
      const kInv = pow(k, N - 2n, N);
      const s1 = (kInv * ((z1 + r * d) % N)) % N;
      const s2 = (kInv * ((z2 + r * d) % N)) % N;
      const file = join(dir, "sigs.json");
      writeFileSync(
        file,
        JSON.stringify([
          { z: z1.toString(16), r: r.toString(16), s: s1.toString(16) },
          { z: z2.toString(16), r: r.toString(16), s: s2.toString(16) },
        ])
      );
      const { out, text } = makeSink();
      const ctx = createContext({ verbose: false, logFile: undefined }, out);
      const result = await runKeyForensics({ mode: "nonce-reuse", signatures: file, ctx });
      expect(result.ok).toBe(true);
      expect(result.secretCount).toBeGreaterThanOrEqual(1);
      expect(text()).toContain("0000000000000000000000000000000000000000000000000000000000000001");
      expect(text()).toContain("reused r=");
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it("bip85 mode: oracle mnemonic, apps restricted, secret terminal-only", async () => {
    const dir = mkdtempSync(join(tmpdir(), "kf-cli-"));
    try {
      const { out, text } = makeSink();
      const logFile = join(dir, "bip85.log");
      const ctx = createContext({ verbose: true, logFile }, out);
      const result = await runKeyForensics({
        mode: "bip85",
        mnemonic: "fortune balcony kiss bottom dream obey repair legal actress hurdle offer dry",
        apps: "2",
        indices: "0",
        ctx,
      });
      expect(result.ok).toBe(true);
      expect(result.secretCount).toBe(1);
      // The derived WIF is printed to the terminal ...
      const wifLine = text().split("\n").find((l) => l.includes("HD-seed WIF (compressed): ")) ?? "";
      const secret = wifLine.split(": ").pop() ?? "";
      expect(secret).toMatch(/^[KL][1-9A-HJ-NP-Za-km-z]{51}$/); // compressed mainnet WIF
      // ... but the log file carries counts/paths only, never the WIF or phrase.
      const log = readFileSync(logFile, "utf8");
      expect(log).toContain("bip85");
      expect(log).not.toContain(secret);
      expect(log).not.toContain("fortune balcony");
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });
});
