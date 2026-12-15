// Task G1 — ECDSA nonce-reuse private-key recovery (the headline method).
//
// MATH (pure BigInt modular arithmetic, secp256k1 order n from @noble/curves):
//   Two ECDSA signatures under one key that share the nonce k leak d completely:
//     s1 = k^-1 (z1 + r*d) mod n     and     s2 = k^-1 (z2 + r*d) mod n
//   Subtracting kills r*d:
//     (s1 - s2) k = z1 - z2   =>   k = (z1 - z2) / (s1 - s2) mod n
//     r*d = s1*k - z1        =>   d = (s1*k - z1) / r  mod n
//   A repeated `r` under one pubkey is the offline fingerprint of the reuse;
//   the modular inverse is r^(n-2) mod n via BigInt exponentiation (n prime,
//   Fermat's little theorem) — no extended-Euclid needed.
//
//   Degenerate case: s1 ≡ s2 (mod n) makes the denominator vanish (e.g. the two
//   rows are the same signature, or z1 ≡ z2 with the same k) — skipped with a
//   note, never a crash.
//
//   Verification: the solved k must regenerate r — x-coordinate of k*G equals r.
//   Both signature equations then hold for d automatically (z2 + r*d = s2*k
//   follows from k = (z1-z2)/(s1-s2)), so the point multiply is the only real
//   gate; garbage / non-reuse input fails it with overwhelming probability.
//   When a pubkey is supplied, d*G must also equal it — that is the
//   strongest verification and the primary output.
//
//   Note: -k has the same x-coordinate as k, so the equation system admits a
//   second candidate d2 (the key that signs the same messages with nonce -k).
//   Both are reported when they differ; a supplied pubkey disambiguates.
//
// SCOPE: ECDSA (z, r, s) rows only — Schnorr/BIP-340 nonce reuse has the
// analogous break but a different row shape; deferred (see report).
// DEFERRED (brief G1 option b): carving (r,s) pairs out of wallet.dat / memory
// dumps — binary carving of signature pairs is the nontrivial part; exported
// JSON/CSV files parse now.
//
// OFFLINE ONLY: no network, no new dependencies (BigInt + @noble/curves, the
// repo convention per task C).

import { secp256k1 } from "@noble/curves/secp256k1";

/** secp256k1 group order n. */
const N = secp256k1.CURVE.n;

/** Modular inverse via Fermat: a^(n-2) mod n (n prime). a must be nonzero mod n. */
function modInverse(a: bigint): bigint {
  return modPow(a, N - 2n);
}

function modPow(base: bigint, exp: bigint): bigint {
  let result = 1n;
  let b = ((base % N) + N) % N;
  let e = exp;
  while (e > 0n) {
    if (e & 1n) result = (result * b) % N;
    b = (b * b) % N;
    e >>= 1n;
  }
  return result;
}

/** Normalize a hex string (optional 0x prefix) to lowercase, no prefix. */
function normHex(v: string): string {
  const t = v.trim().toLowerCase();
  return t.startsWith("0x") ? t.slice(2) : t;
}

/** One parsed (z, r, s[, pubkey]) signature row. */
export interface SignatureRow {
  /** Message hash / digest the signature commits to, as a BigInt (mod n at use time). */
  z: bigint;
  r: bigint;
  s: bigint;
  /** Optional compressed (33-byte) or uncompressed (65-byte) pubkey hex. */
  pubkey?: string;
  /** Row label for reports: CSV line number or JSON array index. */
  label: string;
}

const Z_KEYS = ["z", "z_hex", "message_hash", "messagehash", "msg", "digest"];
const PUBKEY_KEYS = ["pubkey", "pub_key", "publickey", "pk"];

function pickField(
  row: Record<string, unknown>,
  keys: string[],
  label: string,
  required: boolean
): string | undefined {
  for (const k of keys) {
    const v = row[k];
    if (typeof v === "string" && v.trim() !== "") return v;
    if (typeof v === "number") return v.toString(16);
  }
  if (required) {
    throw new Error(
      `nonce-reuse: ${label} is missing a required field — expected one of: ${keys.join(", ")}`
    );
  }
  return undefined;
}

function parseRow(raw: Record<string, unknown>, label: string): SignatureRow {
  const zHex = pickField(raw, Z_KEYS, label, true) as string;
  const rHex = pickField(raw, ["r"], label, true) as string;
  const sHex = pickField(raw, ["s"], label, true) as string;
  const pubkey = pickField(raw, PUBKEY_KEYS, label, false);
  const row: SignatureRow = {
    z: BigInt("0x" + normHex(zHex)),
    r: BigInt("0x" + normHex(rHex)),
    s: BigInt("0x" + normHex(sHex)),
    label,
  };
  if (pubkey !== undefined) {
    const pk = normHex(pubkey);
    if (pk.length !== 66 && pk.length !== 130) {
      throw new Error(
        `nonce-reuse: ${label} pubkey must be 66 (compressed) or 130 (uncompressed) hex chars, got ${pk.length}`
      );
    }
    row.pubkey = pk;
  }
  return row;
}

/**
 * Parse an exported-signatures file: a JSON array of {z, r, s[, pubkey]} rows
 * (or an object with a `signatures` array) or a CSV with a header row whose
 * column names include z/r/s (aliases above) and optionally a pubkey column.
 * Format is auto-detected: text starting with `[` or `{` is JSON, else CSV.
 */
export function parseSignatureFile(text: string, sourceName: string): SignatureRow[] {
  const trimmed = text.trim();
  if (trimmed === "") {
    throw new Error(`nonce-reuse: ${sourceName} is empty`);
  }

  if (trimmed.startsWith("[") || trimmed.startsWith("{")) {
    let data: unknown;
    try {
      data = JSON.parse(trimmed);
    } catch (err) {
      throw new Error(`nonce-reuse: ${sourceName} is not valid JSON — ${(err as Error).message}`);
    }
    const rows = Array.isArray(data)
      ? data
      : typeof data === "object" && data !== null && Array.isArray((data as { signatures?: unknown }).signatures)
        ? (data as { signatures: unknown[] }).signatures
        : null;
    if (rows === null) {
      throw new Error(
        `nonce-reuse: ${sourceName} JSON must be an array of rows or an object with a "signatures" array`
      );
    }
    return rows.map((raw, i) => {
      if (typeof raw !== "object" || raw === null) {
        throw new Error(`nonce-reuse: ${sourceName} row ${i} is not an object`);
      }
      return parseRow(raw as Record<string, unknown>, `${sourceName} row ${i}`);
    });
  }

  // CSV: header row required.
  const lines = trimmed.split(/\r?\n/).filter((l) => l.trim() !== "");
  if (lines.length < 2) {
    throw new Error(`nonce-reuse: ${sourceName} CSV has a header but no data rows`);
  }
  const header = (lines[0] as string).split(",").map((h) => h.trim().toLowerCase());
  const colOf = (keys: string[]): number => {
    for (const k of keys) {
      const i = header.indexOf(k);
      if (i >= 0) return i;
    }
    return -1;
  };
  const zCol = colOf(Z_KEYS);
  const rCol = colOf(["r"]);
  const sCol = colOf(["s"]);
  const pkCol = colOf(PUBKEY_KEYS);
  for (const [name, col] of [["z", zCol], ["r", rCol], ["s", sCol]] as const) {
    if (col < 0) {
      throw new Error(`nonce-reuse: ${sourceName} CSV header lacks a "${name}" column`);
    }
  }
  const rows: SignatureRow[] = [];
  for (let i = 1; i < lines.length; i++) {
    const cells = (lines[i] as string).split(",").map((c) => c.trim());
    const raw: Record<string, unknown> = {
      z: cells[zCol],
      r: cells[rCol],
      s: cells[sCol],
    };
    if (pkCol >= 0 && cells[pkCol] !== undefined && cells[pkCol] !== "") {
      raw.pubkey = cells[pkCol];
    }
    rows.push(parseRow(raw, `${sourceName} line ${i + 1}`));
  }
  return rows;
}

/** A recovered private key candidate with its verification status. */
export interface NonceReuseRecovery {
  /** The recovered private key, 32-byte big-endian hex (secret). */
  dHex: string;
  /** The reused r value the recovery came from, hex. */
  rHex: string;
  /**
   * "pubkey"  — d*G equals the supplied pubkey (strongest verification);
   * "nonce"   — the solved k regenerates r via k*G (no pubkey supplied);
   * never "none": unverified recoveries are dropped.
   */
  verification: "pubkey" | "nonce";
  /** Human-readable provenance: which rows produced this candidate. */
  provenance: string;
}

export interface NonceReuseReport {
  recoveries: NonceReuseRecovery[];
  /** Counts only — never key material (logs may carry these). */
  scannedRows: number;
  reusedRGroups: number;
  solvedPairs: number;
  skippedDegenerate: number;
  failedPairs: number;
  notes: string[];
}

/** x-coordinate check: does scalar k regenerate r? (k*G's x mod n === r). */
function kRegeneratesR(k: bigint, r: bigint): boolean {
  if (k <= 0n || k >= N) return false;
  const pubkey = secp256k1.getPublicKey(k, true); // compressed, 33 bytes
  const x = BigInt("0x" + Buffer.from(pubkey.subarray(0, 32)).toString("hex"));
  return x === ((r % N) + N) % N;
}

/** Does d*G match the supplied pubkey hex (compressed or uncompressed)? */
function dMatchesPubkey(d: bigint, pubkeyHex: string): boolean {
  const uncompressed = Buffer.from(secp256k1.getPublicKey(d, false)).toString("hex");
  const compressed = Buffer.from(secp256k1.getPublicKey(d, true)).toString("hex");
  return pubkeyHex === uncompressed || pubkeyHex === compressed;
}

function toKeyHex(d: bigint): string {
  return d.toString(16).padStart(64, "0");
}

/**
 * Scan parsed signature rows for reused nonces and recover private keys.
 * Rows are grouped by (optional pubkey, r); every pair within a group of 2+ is
 * solved; recoveries are deduplicated by key.
 */
export function recoverFromReuse(rows: SignatureRow[]): NonceReuseReport {
  const notes: string[] = [];
  const groups = new Map<string, SignatureRow[]>();
  for (const row of rows) {
    const key = `${row.pubkey ?? ""}:${row.r.toString(16)}`;
    const g = groups.get(key);
    if (g) g.push(row);
    else groups.set(key, [row]);
  }
  let reusedRGroups = 0;
  let solvedPairs = 0;
  let skippedDegenerate = 0;
  let failedPairs = 0;
  const recoveries: NonceReuseRecovery[] = [];
  const seenKeys = new Set<string>();

  for (const [, group] of groups) {
    if (group.length < 2) continue;
    reusedRGroups++;
    const rHex = (group[0] as SignatureRow).r.toString(16);
    for (let i = 0; i < group.length; i++) {
      for (let j = i + 1; j < group.length; j++) {
        const a = group[i] as SignatureRow;
        const b = group[j] as SignatureRow;
        // Degenerate: s1 ≡ s2 (mod n) — denominator vanishes (same signature,
        // or identical z with the same nonce). Skip with a note.
        const ds = ((a.s - b.s) % N + N) % N;
        if (ds === 0n) {
          skippedDegenerate++;
          notes.push(`degenerate pair ${a.label}+${b.label}: s1 ≡ s2 (mod n) — skipped`);
          continue;
        }
        const dz = ((a.z - b.z) % N + N) % N;
        const k = (dz * modInverse(ds)) % N;
        if (k === 0n) {
          skippedDegenerate++;
          notes.push(`degenerate pair ${a.label}+${b.label}: solved k = 0 — skipped`);
          continue;
        }
        // The real gate: k must regenerate r. Failing this means the rows do
        // not actually share a nonce (or contain corrupt data).
        if (!kRegeneratesR(k, a.r)) {
          failedPairs++;
          continue;
        }
        solvedPairs++;
        // d = (s1*k - z1) / r mod n; also try -k (same x-coordinate, second
        // candidate class). Both are reported when they differ.
        const rInv = modInverse(((a.r % N) + N) % N);
        for (const kk of [k, N - k]) {
          const d = (((a.s * kk - a.z) % N) * rInv % N + N) % N;
          if (d <= 0n || d >= N) continue; // invalid key (probability ~2^-128)
          const dHex = toKeyHex(d);
          if (seenKeys.has(dHex)) continue;
          seenKeys.add(dHex);
          const pubkey = a.pubkey ?? b.pubkey;
          const matches = pubkey === undefined ? undefined : dMatchesPubkey(d, pubkey);
          if (matches === false) continue; // pubkey supplied and rules this candidate out
          recoveries.push({
            dHex,
            rHex,
            verification: pubkey === undefined ? "nonce" : "pubkey",
            provenance: `${a.label} + ${b.label} (reused r=${rHex})`,
          });
        }
      }
    }
  }

  return {
    recoveries,
    scannedRows: rows.length,
    reusedRGroups,
    solvedPairs,
    skippedDegenerate,
    failedPairs,
    notes,
  };
}