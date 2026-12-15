// Forensic BIP-39 mnemonic scanner — find plaintext seed phrases in raw bytes.
//
// OFFLINE ONLY: pure byte scanning + the local `bip39` wordlist. No network.
//
// DESIGN NOTES (offset semantics + tokenizer):
//   The brief suggests converting the buffer to a UTF-8 string first, but that
//   makes byte offsets drift: invalid bytes are replaced by U+FFFD and
//   multi-byte sequences change length, so string positions no longer map 1:1
//   to buffer bytes. Since BIP-39 English words are pure lowercase ASCII and
//   every plausible separator (whitespace, newlines, null bytes, punctuation)
//   is also ASCII, this scanner tokenizes the ORIGINAL buffer at the byte
//   level instead — no conversion, no drift.
//
//   TOKENIZER: a token is a maximal run of ASCII alphanumerics
//   ([a-zA-Z0-9]); every other byte (whitespace, newlines, NUL, punctuation,
//   invalid UTF-8, multi-byte sequences) is a delimiter. Digits are included
//   in token characters on purpose: they keep alphanumeric noise like "able1"
//   from yielding the accidental word "able". Matching is case-sensitive and
//   against the lowercase BIP-39 English wordlist only.
//
//   MnemonicHit.offset is the exact byte offset of the phrase's FIRST WORD in
//   the original buffer (leading delimiters are not included). MnemonicHit.phrase
//   is the canonical single-space-joined form of the words, not the raw bytes.
//
// DEDUP / SELECTION POLICY (checksum-guided, longest-valid-first, non-overlapping):
//   Scanning finds maximal runs of consecutive wordlist tokens and, per run of
//   length L:
//     1. if L >= 24, slide 24-word windows left to right; the first window
//        passing validateMnemonic is emitted as a 24-word hit and scanning
//        resumes AFTER that window;
//     2. otherwise (or if no 24-window is valid), slide 12-word windows; the
//        first valid one is emitted as a 12-word hit and scanning resumes after
//        it;
//     3. if NO window of either size validates, a single "lead" hit is emitted:
//        the first 12 words of the run with checksumValid false (the caller
//        can inspect or ignore leads), and the whole run is consumed.
//   A 24-word mnemonic therefore yields exactly ONE 24-word hit — its embedded
//   12-word windows are never reported, in any validity state. Runs shorter
//   than 12 words are never reported.
//
//   Rationale: BIP-39 words are common English words, so ordinary prose can
//   produce long wordlist runs. The BIP-39 checksum (32 bits for 12 words,
//   64+ for 24) is the discriminator; searching windows INSIDE the run (not
//   just from the run start) keeps the brief's canonical example working even
//   when a wordlist word ("garbage", "noise", ...) happens to precede the
//   real phrase.
//
// Performance: one linear pass; wordlist membership is a Set lookup (2048
// entries). A 1 GiB swap file scans in seconds.

import { validateMnemonic, wordlists } from "bip39";

const BIP39_WORDS = new Set<string>(wordlists.english);

/** A mnemonic phrase found in a buffer. */
export interface MnemonicHit {
  /** Byte offset of the phrase's first word in the original buffer. */
  offset: number;
  /** The words joined by single spaces (canonical form). */
  phrase: string;
  /** 12 or 24. */
  wordCount: number;
  /** true when `validateMnemonic(phrase)` passes (wordlist + BIP-39 checksum). */
  checksumValid: boolean;
}

/** Byte ranges that may continue a token: ASCII alphanumerics. */
function isTokenByte(b: number): boolean {
  return (
    (b >= 0x30 && b <= 0x39) || // 0-9
    (b >= 0x41 && b <= 0x5a) || // A-Z
    (b >= 0x61 && b <= 0x7a) // a-z
  );
}

interface Token {
  word: string;
  /** Byte offset of this token's first byte. */
  offset: number;
}

/** Tokenize the buffer: maximal ASCII alphanumeric runs, with byte offsets. */
function tokenize(buf: Buffer): Token[] {
  const tokens: Token[] = [];
  let i = 0;
  while (i < buf.length) {
    if (isTokenByte(buf[i] as number)) {
      const start = i;
      while (i < buf.length && isTokenByte(buf[i] as number)) i++;
      // Token bytes are ASCII, so latin1 == ASCII decoding; no UTF-8 involved.
      tokens.push({ word: buf.toString("latin1", start, i), offset: start });
    } else {
      i++;
    }
  }
  return tokens;
}

/** Validate a `size`-word window of the token stream starting at `start`. */
function validWindow(tokens: Token[], start: number, size: number): boolean {
  const phrase = tokens
    .slice(start, start + size)
    .map((tok) => tok.word)
    .join(" ");
  return validateMnemonic(phrase);
}

function emitHit(
  hits: MnemonicHit[],
  tokens: Token[],
  start: number,
  size: number
): void {
  const slice = tokens.slice(start, start + size);
  const phrase = slice
    .map((tok) => tok.word)
    .join(" ");
  hits.push({
    offset: slice[0]!.offset,
    phrase,
    wordCount: size,
    checksumValid: validateMnemonic(phrase),
  });
}

/**
 * Scan a buffer for sequences of 12 or 24 consecutive BIP-39 English words.
 * Returns all hits with their byte offsets and checksum validity, deduplicated
 * per the checksum-guided, longest-valid-first, non-overlapping policy
 * documented above.
 */
export function scanForMnemonics(buf: Buffer): MnemonicHit[] {
  const tokens = tokenize(buf);
  const hits: MnemonicHit[] = [];

  let t = 0;
  while (t < tokens.length) {
    if (!BIP39_WORDS.has(tokens[t]!.word)) {
      t++;
      continue;
    }

    // Maximal wordlist run [t, runEnd).
    let runEnd = t;
    while (runEnd < tokens.length && BIP39_WORDS.has(tokens[runEnd]!.word)) {
      runEnd++;
    }
    const runLen = runEnd - t;
    if (runLen < 12) {
      t++;
      continue;
    }

    // 1) 24-word windows: first checksum-valid one wins; consume past it.
    let consumed = false;
    if (runLen >= 24) {
      for (let p = t; p + 24 <= runEnd; p++) {
        if (validWindow(tokens, p, 24)) {
          emitHit(hits, tokens, p, 24);
          t = p + 24;
          consumed = true;
          break;
        }
      }
    }

    // 2) 12-word windows: first checksum-valid one wins; consume past it.
    if (!consumed) {
      for (let p = t; p + 12 <= runEnd; p++) {
        if (validWindow(tokens, p, 12)) {
          emitHit(hits, tokens, p, 12);
          t = p + 12;
          consumed = true;
          break;
        }
      }
    }

    // 3) No valid window: emit a single 12-word "lead" at the run start and
    //    consume the whole run.
    if (!consumed) {
      emitHit(hits, tokens, t, 12);
      t = runEnd;
    }
  }

  return hits;
}