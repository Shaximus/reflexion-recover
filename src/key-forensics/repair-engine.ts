// Shared enumerate-and-filter engine for damaged-key repair (task G2 wif-repair
// and G3 xprv-repair ride on this engine; the format-specific validators live in
// wif-repair.ts / xprv-repair.ts).
//
// OFFLINE ONLY: pure string manipulation — no network, no new crypto.
//
// HOW IT WORKS: a damaged key (handwritten / screenshot-OCR'd backup) is fed in
// as a string where each unreadable CHARACTER is masked with `?` or `.`. The
// engine enumerates every combination of alphabet characters at the mask
// positions (radix 58 for Base58 strings, 16 for hex) and yields each repaired
// candidate string; the caller applies the format's validity filter (Base58Check
// checksum + version byte + key range for WIF / extended keys; secp256k1 range
// for bare hex). Checksum filtering is what makes this non-brute-force: a wrong
// fill fails the 4-byte double-SHA256 checksum with probability 1 - 2^-32.
//
// Cost: radix^maskCount candidates examined. 58^3 ≈ 195k (instant), 58^4 ≈
// 11.3M (seconds-to-minutes); 256^4 ≈ 4.3e9 for byte-masked hex (minutes to
// hours) — callers pass maxCandidates + onProgress so long runs report and can
// stop early.

/** Characters that mark one unknown position. */
const MASK_CHARS = new Set(["?", "."]);

/** Bitcoin Base58 alphabet: alphanumeric minus 0, O, I, l (same set as src/utils/base58.ts). */
const BASE58_CHARS =
  "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
const BASE58_SET = new Set(BASE58_CHARS.split(""));

const HEX_CHARS = "0123456789abcdef";
const HEX_SET = new Set("0123456789abcdefABCDEF".split(""));

/** Input encoding whose alphabet the mask positions are filled from. */
export type RepairFormat = "base58" | "hex";

/** A parsed template: the original string + mask positions + fill radix. */
export interface MaskedTemplate {
  /** The input string (trimmed), masks intact. */
  template: string;
  /** Index of every mask character, in string order. */
  positions: number[];
  /** Alphabet size per mask position: 58 (Base58) or 16 (hex). */
  radix: number;
}

/**
 * Parse a damaged key string into an enumerable template. Throws when a
 * non-mask character falls outside the format's alphabet.
 */
export function parseMaskedTemplate(input: string, format: RepairFormat): MaskedTemplate {
  const set = format === "base58" ? BASE58_SET : HEX_SET;
  const radix = format === "base58" ? 58 : 16;
  const template = input.trim();
  const positions: number[] = [];
  for (let i = 0; i < template.length; i++) {
    const ch = template[i] as string;
    if (MASK_CHARS.has(ch)) {
      positions.push(i);
    } else if (!set.has(ch)) {
      throw new Error(
        `repair: character "${ch}" at position ${i} is not ${
          format === "base58" ? "a Base58 alphabet character" : "a hex digit"
        }`
      );
    }
  }
  return { template, positions, radix };
}

/** Total candidate count = radix^maskCount; throws on numeric overflow (>2^53). */
export function totalCombinations(mt: MaskedTemplate): number {
  let total = 1;
  for (let i = 0; i < mt.positions.length; i++) {
    total *= mt.radix;
    if (total > Number.MAX_SAFE_INTEGER) {
      throw new Error(
        `repair: too many masked positions (${mt.positions.length} × radix ${mt.radix}) — ` +
          `enumeration would exceed 2^53 combinations`
      );
    }
  }
  return total;
}

export interface EnumerateOptions {
  /** Stop after examining this many candidates (default: all combinations). */
  maxCandidates?: number;
  /** Called with the running examined count every PROGRESS_EVERY candidates. */
  onProgress?: (examined: number) => void;
}

const PROGRESS_EVERY = 1_000_000;

/** Cancel-check granularity: responsive cancellation without per-candidate overhead. */
export const CANCEL_CHECK_EVERY = 10_000;

/**
 * Yield every candidate string produced by filling each mask position with
 * each alphabet character (rightmost position counts fastest). With zero masks
 * the template itself is yielded once. Stops early at `maxCandidates`.
 */
export function* enumerateCandidates(
  mt: MaskedTemplate,
  opts: EnumerateOptions = {}
): Generator<string> {
  const n = mt.positions.length;
  const cap = opts.maxCandidates ?? Infinity;
  if (n === 0) {
    yield mt.template;
    return;
  }
  const alphabet = mt.radix === 58 ? BASE58_CHARS : HEX_CHARS;
  const digits = new Array<number>(n).fill(0);
  const chars = mt.template.split("");
  let examined = 0;
  for (;;) {
    for (let j = 0; j < n; j++) {
      chars[mt.positions[j] as number] = alphabet[digits[j] as number] as string;
    }
    yield chars.join("");
    examined++;
    if (opts.onProgress && examined % PROGRESS_EVERY === 0) {
      opts.onProgress(examined);
    }
    if (examined >= cap) return;
    // Mixed-radix increment: the LAST mask position counts fastest.
    let j = n - 1;
    while (j >= 0) {
      digits[j] = (digits[j] as number) + 1;
      if ((digits[j] as number) < mt.radix) break;
      digits[j] = 0;
      j--;
    }
    if (j < 0) return; // exhausted every combination
  }
}
