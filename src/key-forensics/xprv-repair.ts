// Task G3 — Base58Check checksum repair for damaged BIP-32 extended keys
// (xprv/xpub and the BIP-49/84 + multisig variants zprv/zpub/yprv/ypub,
// Zprv/Zpub, plus the testnet tprv/uprv/vprv family).
//
// OFFLINE ONLY: same enumerate-and-filter engine as G2 (./repair-engine.ts) and
// the same dependency-free Base58Check (src/utils/base58.ts). BIP-32 extended
// keys are Base58Check strings of exactly 78 bytes: 4 version + 1 depth +
// 4 parent fingerprint + 4 child number + 32 chain code + 32 key (private
// keys carry a 0x00 prefix byte, so the private payload is 1+32). The 4-byte
// checksum is the same double-SHA256 variant as WIF, and the version bytes
// (SLIP-0132) pin the format — together they filter wrong fills with
// probability 1 - 2^-32. This recovers parent/child seed material from
// partially legible handwritten / screenshot-OCR'd backups.
//
// SCOPE: the input format is auto-detected within repair mode (Base58Check
// string); version-byte sanity rejects garbage (unknown 4-byte version → no
// candidate). Private variants additionally range-check the key bytes
// (secp256k1, tiny-secp256k1) and require the 0x00 prefix byte; public variants
// are accepted on checksum + version alone (no cheap point-validity gate here).

import * as tinySecp from "tiny-secp256k1";

import { base58CheckDecode } from "../utils/base58.js";
import {
  CANCEL_CHECK_EVERY,
  enumerateCandidates,
  parseMaskedTemplate,
  totalCombinations,
  type EnumerateOptions,
} from "./repair-engine.js";
import { yieldToEventLoop } from "../utils/yield-loop.js";

/** Hard ceiling on examined candidates (same tier as wif-repair). */
const EXAMINE_CAP = 5_000_000_000;

/**
 * SLIP-0132 registered version bytes for Bitcoin mainnet + testnet extended
 * keys: [4-byte version hex, name, isPrivate]. Source: satoshilabs/slips
 * slip-0132.md (xprv 0x0488ade4 … Vpub 0x02575483).
 */
const EXTENDED_KEY_VERSIONS: ReadonlyArray<readonly [string, string, boolean]> = [
  ["0488ade4", "xprv", true],
  ["0488b21e", "xpub", false],
  ["049d7878", "yprv", true],
  ["049d7cb2", "ypub", false],
  ["04b2430c", "zprv", true],
  ["04b24746", "zpub", false],
  ["0295b005", "Yprv", true],
  ["0295b43f", "Ypub", false],
  ["02aa7a99", "Zprv", true],
  ["02aa7ed3", "Zpub", false],
  ["04358394", "tprv", true],
  ["043587cf", "tpub", false],
  ["044a4e28", "uprv", true],
  ["044a5262", "upub", false],
  ["045f18bc", "vprv", true],
  ["045f1cf6", "vpub", false],
  ["024285b5", "Uprv", true],
  ["024289ef", "Upub", false],
  ["02575048", "Vprv", true],
  ["02575483", "Vpub", false],
];

const VERSION_BY_BYTES = new Map(EXTENDED_KEY_VERSIONS.map(([v]) => [v, true]));
const FORMAT_BY_BYTES = new Map(EXTENDED_KEY_VERSIONS.map(([v, name]) => [v, name]));

export interface XprvRepairOptions {
  /** Reject inputs with more masked positions than this (default 4). */
  maxUnknown?: number;
  /** Enumerate every valid repair instead of stopping at the first (default false). */
  all?: boolean;
  onProgress?: (examined: number) => void;
  /**
   * Cancellation seam (additive — the CLI passes none): checked every
   * CANCEL_CHECK_EVERY candidates; returning true aborts the enumeration and
   * the result carries cancelled: true.
   */
  shouldCancel?: () => boolean;
}

/** One valid repaired extended key. */
export interface XprvRepairCandidate {
  /** The repaired extended-key string exactly as recovered (secret when private). */
  extendedKey: string;
  /** SLIP-132 format name: xprv | xpub | zprv | … */
  format: string;
  /** Whether the format is a private variant. */
  priv: boolean;
  /** Private key hex (private variants only — secret). */
  privateKeyHex?: string;
  /** Chain code hex (always present — half-secret for private variants). */
  chainCodeHex: string;
}

export interface XprvRepairResult {
  ok: boolean;
  maskCount: number;
  combinations: number;
  examined: number;
  truncated: boolean;
  candidates: XprvRepairCandidate[];
  message: string;
  /** True only when shouldCancel aborted the enumeration (additive). */
  cancelled?: boolean;
}

/**
 * Repair a damaged extended key (xprv/xpub/zprv/… with `?`/`.` masks over
 * unreadable characters). Checksum + SLIP-132 version + length + range filter;
 * early exit at the first valid repair unless `all`.
 */
export async function repairExtendedKey(input: string, opts: XprvRepairOptions = {}): Promise<XprvRepairResult> {
  const maxUnknown = opts.maxUnknown ?? 4;
  const mt = parseMaskedTemplate(input, "base58");
  if (mt.positions.length > maxUnknown) {
    return {
      ok: false,
      maskCount: mt.positions.length,
      combinations: 0,
      examined: 0,
      truncated: false,
      candidates: [],
      message:
        `xprv-repair: ${mt.positions.length} masked positions exceed --max-unknown ${maxUnknown} — ` +
        `raise the cap or supply fewer damaged characters`,
    };
  }
  const combinations = totalCombinations(mt);

  const candidates: XprvRepairCandidate[] = [];
  const seen = new Set<string>();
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
    let payload: Buffer;
    try {
      payload = base58CheckDecode(candidateStr);
    } catch {
      continue; // bad checksum / structure
    }
    if (payload.length !== 78) continue;
    const version = payload.subarray(0, 4).toString("hex");
    const name = FORMAT_BY_BYTES.get(version);
    if (name === undefined || !VERSION_BY_BYTES.has(version)) continue; // version-byte sanity
    // Private variant names all contain "prv"; public names never do.
    const priv = name.includes("prv");
    // Payload structure gate: private payloads carry 0x00 || key(32); the
    // chain code lives at bytes 13..44 for every variant.
    if (priv && !(payload[45] === 0x00 && tinySecp.isPrivate(payload.subarray(46, 78)))) {
      continue;
    }

    if (!seen.has(candidateStr)) {
      seen.add(candidateStr);
      const candidate: XprvRepairCandidate = {
        extendedKey: candidateStr,
        format: name,
        priv,
        chainCodeHex: payload.subarray(13, 45).toString("hex"),
      };
      if (priv) {
        candidate.privateKeyHex = payload.subarray(46, 78).toString("hex");
      }
      candidates.push(candidate);
    }
    if (!opts.all) break; // early exit: the first valid fill is THE repair
  }

  if (examined >= EXAMINE_CAP && examined < combinations) truncated = true;

  const message =
    candidates.length === 0
      ? `xprv-repair: no valid extended key found among ${examined.toLocaleString()} examined candidate(s)` +
        (truncated ? ` (stopped at the ${EXAMINE_CAP.toLocaleString()}-candidate cap)` : "")
      : `xprv-repair: ${candidates.length} valid candidate(s) from ${examined.toLocaleString()} examined`;

  return {
    ok: candidates.length > 0,
    maskCount: mt.positions.length,
    combinations,
    examined,
    truncated,
    candidates,
    message,
    ...(cancelled ? { cancelled: true } : {}),
  };
}
