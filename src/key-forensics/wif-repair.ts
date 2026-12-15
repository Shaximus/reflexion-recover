// Task G2 — WIF / Base58Check checksum-aided repair of a damaged private key.
//
// OFFLINE ONLY: rides the shared enumerate-and-filter engine
// (./repair-engine.ts), the repo's dependency-free Base58Check
// (src/utils/base58.ts — preferred over the bs58check package per repo
// convention), tiny-secp256k1 for the range check, @noble/curves for pubkey
// derivation and bitcoinjs-lib payments for addresses. No network, no new deps.
//
// INPUT (two shapes, auto-detected from the unmasked characters):
//   - a WIF string (51 chars uncompressed / 52 compressed, 5/K/L lead) with
//     `?`/`.` masks over unreadable Base58 characters;
//   - a 64-hex-char raw key with `?` masks (nibble) — NO checksum exists for
//     bare hex, so hex repair can only range-filter: every in-range candidate
//     is a valid key and the result is a candidate SET, not one key.
//
// FILTER (WIF path): 4-byte double-SHA256 checksum + 0x80 version byte +
// 33/34-byte payload + 0x01 compressed flag when present + secp256k1 range.
// A wrong fill fails the checksum with probability 1 - 2^-32, which is what
// makes this non-brute-force.
//
// EXTRAS (brief G2):
//   - compressed vs uncompressed ambiguity: every candidate reports BOTH
//     address forms (legacy P2PKH and native-segwit P2WPKH) so the operator
//     can match whichever the wallet used;
//   - endianness-swap class: the byte-reversed key bytes are tested as a free
//     extra candidate (a common copy/paste mistake turns a valid key into its
//     byte-reverse; if the REVERSE is in range, it is reported alongside).
//
// COST: 58^k candidates for k masked WIF characters (k<=3 instant, k=4 ≈
// 11.3M — seconds to minutes) with progress reporting; default stops at the
// first valid repair (early exit), `all` continues to exhaustion.

import * as bitcoin from "bitcoinjs-lib";
import { secp256k1 } from "@noble/curves/secp256k1";
import * as tinySecp from "tiny-secp256k1";

import { base58CheckDecode, base58CheckEncode } from "../utils/base58.js";
import {
  CANCEL_CHECK_EVERY,
  enumerateCandidates,
  parseMaskedTemplate,
  totalCombinations,
  type EnumerateOptions,
} from "./repair-engine.js";
import { yieldToEventLoop } from "../utils/yield-loop.js";

/** Hard ceiling on examined candidates so a k=8 hex mask cannot run forever. */
const EXAMINE_CAP = 5_000_000_000; // ≈ 256^4 (4.3e9) + headroom — brief's "minutes-to-hours" tier
/** Cap on reported hex-repair candidates (256^k valid keys without a checksum). */
const MAX_REPORTED = 1_000;

/** Which input shape was detected for a damaged key string. */
export type DamagedKeyFormat = "wif" | "hex";

export interface WifRepairOptions {
  /** Reject inputs with more masked positions than this (default 4). */
  maxUnknown?: number;
  /** Enumerate every valid repair instead of stopping at the first (default false). */
  all?: boolean;
  /** Progress callback (examined count), wired to the CLI's progress reporting. */
  onProgress?: (examined: number) => void;
  /**
   * Cancellation seam (additive — the CLI passes none): checked every
   * CANCEL_CHECK_EVERY candidates; returning true aborts the enumeration and
   * the result carries cancelled: true.
   */
  shouldCancel?: () => boolean;
}

/** One valid repaired key with both WIF forms and both address forms. */
export interface WifRepairCandidate {
  /** 32-byte private key, hex (secret — terminal-only). */
  keyHex: string;
  /** The repaired WIF string exactly as recovered. */
  wif: string;
  /** Whether the repaired WIF carries the 0x01 compressed flag. */
  compressed: boolean;
  /** Legacy P2PKH address (uncompressed pubkey of the key). */
  addressP2pkh: string;
  /** Native-segwit P2WPKH address (compressed pubkey of the key). */
  addressP2wpkh: string;
  /** The byte-reversed key when it is also in secp256k1 range (endianness-swap class). */
  swappedKeyHex?: string;
}

export interface WifRepairResult {
  ok: boolean;
  format: DamagedKeyFormat;
  /** Masked positions found in the input. */
  maskCount: number;
  /** Total combinations the filter would examine (radix^maskCount). */
  combinations: number;
  /** How many candidates were actually examined. */
  examined: number;
  /** True when the examine cap was hit before exhaustion. */
  truncated: boolean;
  candidates: WifRepairCandidate[];
  message: string;
  /** True only when shouldCancel aborted the enumeration (additive). */
  cancelled?: boolean;
}

/**
 * Detect the input shape from the template length (masks occupy their own
 * positions) + the unmasked characters' alphabet.
 */
export function detectDamagedFormat(input: string): DamagedKeyFormat | null {
  const template = input.trim();
  const stripped = template.replace(/[?.]/g, "");
  // 64-hex raw key (masks may cover nibbles or whole bytes).
  if (template.length === 64 && /^[0-9a-fA-F]+$/.test(stripped)) return "hex";
  // 51/52-char Base58 WIF (masks cover unreadable characters).
  if ((template.length === 51 || template.length === 52) && /^[1-9A-HJ-NP-Za-km-z]+$/.test(stripped)) {
    return "wif";
  }
  return null;
}

/** Validate a candidate Base58Check payload as a mainnet WIF (0x80, 33/34 bytes, range). */
function validWifPayload(payload: Buffer): boolean {
  if (payload.length !== 33 && payload.length !== 34) return false;
  if (payload[0] !== 0x80) return false;
  if (payload.length === 34 && payload[33] !== 0x01) return false;
  return tinySecp.isPrivate(payload.subarray(1, 33));
}

function buildCandidate(key: Buffer, wif: string, compressed: boolean): WifRepairCandidate {
  const network = bitcoin.networks.bitcoin;
  const pubkeyCompressed = Buffer.from(secp256k1.getPublicKey(key, true));
  const pubkeyUncompressed = Buffer.from(secp256k1.getPublicKey(key, false));
  const swapped = Buffer.from(key).reverse();
  const candidate: WifRepairCandidate = {
    keyHex: key.toString("hex"),
    wif,
    compressed,
    addressP2pkh: bitcoin.payments.p2pkh({ pubkey: pubkeyUncompressed, network }).address ?? "",
    addressP2wpkh: bitcoin.payments.p2wpkh({ pubkey: pubkeyCompressed, network }).address ?? "",
  };
  if (tinySecp.isPrivate(swapped)) {
    candidate.swappedKeyHex = swapped.toString("hex");
  }
  return candidate;
}

/**
 * Repair a damaged WIF or raw hex key. WIF path: Base58Check-checksum-filtered
 * enumeration (early exit by default, `all` enumerates everything). Hex path:
 * range-only filter (no checksum exists) — reports the candidate set.
 */
export async function repairWif(input: string, opts: WifRepairOptions = {}): Promise<WifRepairResult> {
  const maxUnknown = opts.maxUnknown ?? 4;
  const format = detectDamagedFormat(input);
  if (format === null) {
    return {
      ok: false,
      format: "wif",
      maskCount: 0,
      combinations: 0,
      examined: 0,
      truncated: false,
      candidates: [],
      message:
        "wif-repair: input is neither a 51/52-char Base58 WIF nor a 64-hex-char key " +
        "(masks `?`/`.` allowed over unreadable characters)",
    };
  }

  const mt = parseMaskedTemplate(input, format === "wif" ? "base58" : "hex");
  if (mt.positions.length > maxUnknown) {
    return {
      ok: false,
      format,
      maskCount: mt.positions.length,
      combinations: 0,
      examined: 0,
      truncated: false,
      candidates: [],
      message:
        `wif-repair: ${mt.positions.length} masked positions exceed --max-unknown ${maxUnknown} — ` +
        `raise the cap or supply fewer damaged characters`,
    };
  }
  const combinations = totalCombinations(mt);

  const candidates: WifRepairCandidate[] = [];
  const seenKeys = new Set<string>();
  let examined = 0;
  let truncated = false;
  let cancelled = false;

  const enumOpts: EnumerateOptions = {
    maxCandidates: EXAMINE_CAP,
    onProgress: opts.onProgress,
  };

  for (const candidateStr of enumerateCandidates(mt, enumOpts)) {
    if (examined % CANCEL_CHECK_EVERY === 0) {
      if (opts.shouldCancel?.() === true) {
        cancelled = true;
        break;
      }
      await yieldToEventLoop();
    }
    examined++;
    let key: Buffer | null = null;
    let wif: string | null = null;
    let compressed = false;

    if (format === "wif") {
      // Checksum + version + length + flag + range filter.
      let payload: Buffer;
      try {
        payload = base58CheckDecode(candidateStr);
      } catch {
        continue; // bad checksum / structure — the 1 - 2^-32 filter at work
      }
      if (!validWifPayload(payload)) continue;
      compressed = payload.length === 34;
      key = Buffer.from(payload.subarray(1, 33));
      wif = candidateStr;
    } else {
      // Bare hex: range check ONLY — no checksum exists to filter with.
      const raw = Buffer.from(candidateStr, "hex");
      if (!tinySecp.isPrivate(raw)) continue;
      key = raw;
      wif = base58CheckEncode(Buffer.concat([Buffer.from([0x80]), raw, Buffer.from([0x01])]));
      compressed = true;
    }

    const keyHex = (key as Buffer).toString("hex");
    if (seenKeys.has(keyHex)) continue; // duplicate keys from checksum-region masks
    seenKeys.add(keyHex);
    candidates.push(buildCandidate(key as Buffer, wif as string, compressed));

    // Checksum-filtered WIF repair: the first valid fill is THE repair — stop
    // unless the caller asked for every candidate. Hex repair has no filter
    // signal, so it always enumerates (up to the cap) and reports the set.
    if (format === "wif" && !opts.all) break;
    if (candidates.length >= MAX_REPORTED) break;
  }

  // Did we stop before exhaustion?
  if (examined >= EXAMINE_CAP && examined < combinations) truncated = true;
  if (format === "hex" && examined < combinations) truncated = true;

  const stopNote =
    format === "hex"
      ? ` (stopped at the ${MAX_REPORTED.toLocaleString}-candidate report cap — hex has no checksum, ` +
        `so every in-range fill is a candidate)`
      : truncated
        ? ` (stopped at the ${EXAMINE_CAP.toLocaleString()}-candidate examine cap)`
        : "";
  const message =
    candidates.length === 0
      ? `wif-repair: no valid key found among ${examined.toLocaleString()} examined candidate(s)` + stopNote
      : `wif-repair: ${candidates.length} valid candidate(s) from ${examined.toLocaleString()} examined` + stopNote;

  return {
    ok: candidates.length > 0,
    format,
    maskCount: mt.positions.length,
    combinations,
    examined,
    truncated,
    candidates,
    message,
    ...(cancelled ? { cancelled: true } : {}),
  };
}
