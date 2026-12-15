// Wallet identification — pure, offline, local detection.
//
// `detectWallet` inspects a file / buffer / text and returns the most likely
// WalletType with a confidence score. It is a pure function: no network, no
// side effects. The detection strategy layers the strongest evidence first:
//
//   1. File extension (.dat, .json, .ldb, .btc)  — weak hint (0.6 or less)
//   2. Magic bytes (BerkeleyDB / SQLite / SECO) — strong (0.8-0.9)
//   3. JSON key patterns (keplr / metamask / electrum / bitcoin-core /
//      cosmostation / eternl / aegis) — strongest (0.9+)
//   4. Base58Check string starting with "6P" (BIP-38) — strong (0.92)
//
// The final verdict is the HIGHEST-confidence signal, so a strong JSON/magic
// match always beats a weak extension hint. A file that matches none of the
// known shapes returns { type: "unknown", confidence: 0 } — no false positives.

import { readFileSync } from "node:fs";
import bs58check from "bs58check";
import type { WalletInput, WalletType } from "../types/wallet.js";

/** The outcome of a wallet-detection pass. */
export interface WalletDetectionResult {
  /** The detected wallet type, or "unknown" if nothing matched. */
  type: WalletType;
  /** 0..1 confidence. `unknown` is 0. */
  confidence: number;
  /** Any embedded version marker, or null when absent/unparseable. */
  version: string | null;
  /**
   * Non-sensitive structural fields the detector read out (the recognized JSON
   * object, the "6P" token, the magic name, ...). Encrypted material stays
   * encrypted — no key material is ever exposed here.
   */
  extractedParams: Record<string, unknown>;
}

/** A candidate from a single detection layer. */
interface Signal {
  type: WalletType;
  confidence: number;
  version: string | null;
  extractedParams: Record<string, unknown>;
}

const UNKNOWN: WalletDetectionResult = {
  type: "unknown",
  confidence: 0,
  version: null,
  extractedParams: {},
};

// ---------------------------------------------------------------------------
// Input resolution
// ---------------------------------------------------------------------------

interface ResolvedInput {
  bytes: Buffer | null;
  text: string | null;
  name: string | null;
}

/** Normalize any WalletInput into raw bytes + text + a name (for extension). */
function resolveInput(input: WalletInput): ResolvedInput {
  if (input.kind === "text") {
    return {
      bytes: Buffer.from(input.text, "utf8"),
      text: input.text,
      name: input.name ?? null,
    };
  }
  if (input.kind === "buffer") {
    return {
      bytes: input.data,
      text: input.data.toString("utf8"),
      name: input.name ?? null,
    };
  }
  // kind === "path": read once, tolerate a missing path / directory gracefully.
  let bytes: Buffer | null = null;
  try {
    bytes = readFileSync(input.path);
  } catch {
    bytes = null;
  }
  return {
    bytes,
    text: bytes ? bytes.toString("utf8") : null,
    name: input.path,
  };
}

// ---------------------------------------------------------------------------
// Small helpers
// ---------------------------------------------------------------------------

function isPlainObject(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function hasKey(obj: Record<string, unknown>, key: string): boolean {
  return Object.prototype.hasOwnProperty.call(obj, key);
}

function parseJson(text: string | null): Record<string, unknown> | null {
  if (!text) return null;
  let parsed: unknown;
  try {
    parsed = JSON.parse(text);
  } catch {
    return null;
  }
  return isPlainObject(parsed) ? parsed : null;
}

/** Extract a `version` marker from a JSON object, if present. */
function versionFromJson(json: Record<string, unknown>): string | null {
  const v = json.version;
  if (typeof v === "string" && v.length > 0) return v;
  if (typeof v === "number") return String(v);
  return null;
}

/** Lowercased file extension (without the dot), or null. */
function extensionOf(name: string | null): string | null {
  if (!name) return null;
  const dot = name.lastIndexOf(".");
  if (dot < 0 || dot === name.length - 1) return null;
  return name.slice(dot + 1).toLowerCase();
}

// ---------------------------------------------------------------------------
// Detection layers
// ---------------------------------------------------------------------------

/** Layer 1 — file extension. Weak hints only (≤ 0.6). */
function signalFromExtension(name: string | null): Signal | null {
  const ext = extensionOf(name);
  if (!ext) return null;
  switch (ext) {
    case "dat":
      // Bitcoin Core stores its encrypted key material in a BerkeleyDB `.dat`.
      return { type: "bitcoin-core", confidence: 0.6, version: null, extractedParams: {} };
    case "ldb":
    case "db":
      // LevelDB stores (Keplr/Metamask) vaults; a bare `.ldb` is a weak hint.
      return { type: "keplr", confidence: 0.5, version: null, extractedParams: {} };
    default:
      // `.json` and `.btc` are too ambiguous to map to a single type — the
      // content/magic layers decide. Return nothing so we never misclassify.
      return null;
  }
}

/** Layer 2 — magic bytes. Reliably identifies BerkeleyDB and SQLite. */
function signalFromMagic(bytes: Buffer | null): Signal | null {
  if (!bytes || bytes.length < 4) return null;

  // BerkeleyDB (Bitcoin Core wallet.dat): \x00\x05\x31\x16 at the file head.
  if (
    bytes[0] === 0x00 &&
    bytes[1] === 0x05 &&
    bytes[2] === 0x31 &&
    (bytes[3] === 0x16 || bytes[3] === 0x14 || bytes[3] === 0x15 || bytes[3] === 0x13)
  ) {
    return {
      type: "bitcoin-core",
      confidence: 0.8,
      version: "berkeleydb",
      extractedParams: { magic: "berkeleydb" },
    };
  }

  // SQLite (Electrum wallet.db / wallet.sqlite): "SQLite format 3\0".
  if (bytes.length >= 16) {
    const head = bytes.subarray(0, 15).toString("ascii");
    if (head === "SQLite format 3") {
      return {
        type: "electrum",
        confidence: 0.8,
        version: "sqlite",
        extractedParams: { magic: "sqlite" },
      };
    }
  }

  // Exodus seed.seco (SECO v0 container): "SECO" magic at offset 0. The 4-byte
  // magic is unique among the formats here (JSON files start with `{`, BDB and
  // SQLite have their own magics). The version tag lives at [12]=len, [13..].
  if (bytes.length >= 4 && bytes.subarray(0, 4).toString("ascii") === "SECO") {
    let version: string | null = null;
    try {
      const tagLen = bytes[12] ?? 0;
      if (tagLen > 0 && bytes.length >= 13 + tagLen) {
        version = bytes.toString("utf8", 13, 13 + tagLen);
      }
    } catch {
      version = null;
    }
    return {
      type: "exodus",
      confidence: 0.9,
      version,
      extractedParams: { magic: "seco" },
    };
  }

  return null;
}

/** Layer 3 — JSON key patterns. Strongest evidence; disambiguates by specificity. */
function signalFromJson(text: string | null): Signal | null {
  const json = parseJson(text);
  if (!json) return null;
  const version = versionFromJson(json);

  // -- Keplr (most specific): `userPasswordSalt` and/or a `vaultMap.keyRing`. --
  const hasUpSalt = typeof json.userPasswordSalt === "string";
  const vaultMap = isPlainObject(json.vaultMap) ? json.vaultMap : null;
  const hasVaultMapKeyRing = vaultMap ? Array.isArray(vaultMap.keyRing) : false;
  const hasKeplrCiphers =
    typeof json.userPasswordMac === "string" ||
    typeof json.passwordCipher === "string" ||
    typeof json.aesCounterSalt === "string";

  if (hasUpSalt && (hasVaultMapKeyRing || hasKeplrCiphers)) {
    return { type: "keplr", confidence: 0.97, version, extractedParams: json };
  }
  if (hasVaultMapKeyRing) {
    return { type: "keplr", confidence: 0.95, version, extractedParams: json };
  }
  if (hasUpSalt) {
    // `userPasswordSalt` alone is still Keplr-specific.
    return { type: "keplr", confidence: 0.9, version, extractedParams: json };
  }

  // -- Metamask: `KeyringController` (top level) or a `vault` with data/iv/salt. --
  const keyringController = isPlainObject(json.KeyringController) ? json.KeyringController : null;
  if (keyringController) {
    return { type: "metamask", confidence: 0.96, version, extractedParams: json };
  }
  // A top-level obsidian `crypto` block (MetaMask modern vault) is strongly
  // MetaMask-specific: it carries a `cipherText` + a `kdf` / `kdfparams`.
  // (Electrum's `crypto` blob uses `c` and has no `kdf`/`cipherText`, so this
  //  does not misfire on it.)
  const crypto = isPlainObject(json.crypto) ? json.crypto : null;
  const looksMetamaskCrypto =
    crypto !== null &&
    hasKey(crypto, "cipherText") &&
    (hasKey(crypto, "kdf") || hasKey(crypto, "kdfparams"));
  if (looksMetamaskCrypto) {
    return { type: "metamask", confidence: 0.95, version, extractedParams: json };
  }
  const vault = isPlainObject(json.vault) ? json.vault : null;
  const looksMetamaskVault =
    vault !== null &&
    hasKey(vault, "salt") &&
    (hasKey(vault, "data") || hasKey(vault, "iv"));
  if (looksMetamaskVault) {
    return { type: "metamask", confidence: 0.9, version, extractedParams: json };
  }

  // -- Electrum: `wallet_type` (top level or inside `keystore`). --
  if (typeof json.wallet_type === "string") {
    return { type: "electrum", confidence: 0.95, version, extractedParams: json };
  }
  const keystore = isPlainObject(json.keystore) ? json.keystore : null;
  if (keystore && typeof keystore.wallet_type === "string") {
    return { type: "electrum", confidence: 0.93, version, extractedParams: json };
  }

  // -- Bitcoin Core: `mkey` record. --
  if (isPlainObject(json.mkey)) {
    return { type: "bitcoin-core", confidence: 0.95, version, extractedParams: json };
  }

  // -- Cosmostation extension vault: `encryptedMnemonic` at top level or inside
  //    a `userAccounts` array (each entry carrying it). Field names are unique
  //    to Cosmostation (verified in cosmostation-chrome-extension source). --
  const hasTopEncryptedMnemonic = typeof json.encryptedMnemonic === "string";
  const userAccounts = Array.isArray(json.userAccounts) ? json.userAccounts : [];
  const hasUserAccountMnemonic = userAccounts.some(
    (entry) =>
      isPlainObject(entry) && typeof entry.encryptedMnemonic === "string"
  );
  if (hasTopEncryptedMnemonic || hasUserAccountMnemonic) {
    return { type: "cosmostation", confidence: 0.95, version, extractedParams: json };
  }

  // -- Eternl (Cardano): top-level PBKDF2 salt + ChaCha20-Poly1305 nonce/tag +
  //    an encrypted root-key blob. The top-level `nonce` + `tag` combination is
  //    unique here (MetaMask's crypto block uses kdfparams/mac, no nonce). --
  const hasEternlShape =
    typeof json.salt === "string" &&
    typeof json.nonce === "string" &&
    (typeof json.tag === "string" || typeof json.authTag === "string" || typeof json.mac === "string") &&
    (typeof json.encrypted === "string" || typeof json.cipherText === "string" || typeof json.ct === "string");
  if (hasEternlShape) {
    return { type: "eternl", confidence: 0.94, version, extractedParams: json };
  }

  // -- Aegis Authenticator: top-level `header` holding `slots`, plus a `db` field. --
  //    (slots is an array when the vault is encrypted, null when stored plain.)
  const aegisHeader = isPlainObject(json.header) ? json.header : null;
  if (aegisHeader !== null && hasKey(aegisHeader, "slots") && hasKey(json, "db")) {
    const encrypted = Array.isArray(aegisHeader.slots);
    return {
      type: "aegis",
      confidence: encrypted ? 0.95 : 0.9,
      version,
      extractedParams: json,
    };
  }

  return null;
}

/** Layer 4 — a Base58Check string starting with "6P" (BIP-38). */
function signalFromBip38(text: string | null): Signal | null {
  if (!text) return null;
  const s = text.trim();
  // A BIP-38 encrypted key is a single base58 token; guard against empty / multi-line.
  if (s.length < 20) return null;
  if (/\s/.test(s)) return null;
  if (!s.startsWith("6P")) return null;
  // Validate the checksum — a garbage "6P..." string must NOT be called BIP-38.
  try {
    bs58check.decode(s);
  } catch {
    return null;
  }
  return {
    type: "bip38",
    confidence: 0.92,
    version: null,
    extractedParams: { prefix: "6P", raw: s },
  };
}

// ---------------------------------------------------------------------------
// Public API
// ---------------------------------------------------------------------------

/**
 * Detect the wallet type of an input (file / buffer / text) fully offline.
 * Returns { type: "unknown", confidence: 0 } when nothing matches — the caller
 * should treat low confidence (< 0.5) as "not a known wallet".
 */
export function detectWallet(input: WalletInput): WalletDetectionResult {
  const { bytes, text, name } = resolveInput(input);

  const signals: Signal[] = [];
  const jsonSignal = signalFromJson(text);
  if (jsonSignal) signals.push(jsonSignal);
  const magicSignal = signalFromMagic(bytes);
  if (magicSignal) signals.push(magicSignal);
  const bip38Signal = signalFromBip38(text);
  if (bip38Signal) signals.push(bip38Signal);
  const extSignal = signalFromExtension(name);
  if (extSignal) signals.push(extSignal);

  if (signals.length === 0) return UNKNOWN;

  // Highest confidence wins; this naturally orders content > magic > bip38 >
  // extension, so a specific match is never buried by a weak extension hint.
  let best: Signal = signals[0]!;
  for (const s of signals) {
    if (s.confidence > best.confidence) best = s;
  }

  return {
    type: best.type,
    confidence: best.confidence,
    version: best.version,
    extractedParams: best.extractedParams,
  };
}
