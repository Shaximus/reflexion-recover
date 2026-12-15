// Cosmostation extension vault parser.
//
// Format (source-verified in cosmostation/cosmostation-chrome-extension,
// src/utils/crypto/index.ts + src/utils/crypto/password.ts, and
// src/pages/account/create-wallet/mnemonic/-entry.tsx):
//
//   encryptedMnemonic       = CryptoJS.AES.encrypt(mnemonic, walletPassword).toString()
//                             -> OpenSSL-compatible base64 envelope:
//                                "Salted__" (8 bytes) || salt (8 bytes) || AES-256-CBC ciphertext,
//                                key/IV from EVP_BytesToKey-MD5 (1 iteration), PKCS#7 padding.
//   encryptedRestoreString  = sha512(mnemonic) as lowercase hex (crypto-js enc-hex) — lets us
//                             confirm a recovered mnemonic without trusting padding luck.
//   comparisonPasswordHash  = sha512(walletPassword) as lowercase hex — the fast-path oracle.
//
// On disk the extension keeps these in chrome.storage.local; an export/vault blob
// is JSON that carries `encryptedMnemonic` either at the top level (single
// account) or inside a `userAccounts` array (the real store layout). This
// parser normalizes both shapes into typed records. No network access.

import { readFileSync } from "node:fs";
import type { WalletInput } from "../../types/wallet.js";

/** One Cosmostation account record, normalized. */
export interface CosmostationAccount {
  /** Base64 CryptoJS envelope ("Salted__" + salt + AES-256-CBC ct) of the mnemonic. */
  encryptedMnemonic: string;
  /** sha512(mnemonic) hex, when the vault stored it — a plaintext confirmation oracle. */
  encryptedRestoreString: string | null;
  /** Account name/type metadata (non-sensitive), when present. */
  name: string | null;
}

/** Parsed Cosmostation vault. */
export interface CosmostationVaultParams {
  accounts: CosmostationAccount[];
  /** sha512(password) hex — the fast-path verification oracle (null when absent). */
  comparisonPasswordHash: string | null;
}

/** Extract the raw JSON text from any WalletInput form. Offline only. */
function inputToText(input: WalletInput): string {
  if (input.kind === "text") return input.text;
  if (input.kind === "buffer") return input.data.toString("utf8");
  if (input.kind === "path") return readFileSync(input.path, "utf8");
  throw new Error("Unsupported WalletInput kind");
}

function isPlainObject(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

/** Normalize one account record, or null when it carries no encryptedMnemonic. */
function normalizeAccount(entry: unknown): CosmostationAccount | null {
  if (!isPlainObject(entry)) return null;
  const encrypted = entry.encryptedMnemonic;
  if (typeof encrypted !== "string" || encrypted.length === 0) return null;
  return {
    encryptedMnemonic: encrypted,
    encryptedRestoreString:
      typeof entry.encryptedRestoreString === "string" && entry.encryptedRestoreString.length > 0
        ? entry.encryptedRestoreString.toLowerCase()
        : null,
    name: typeof entry.name === "string" ? entry.name : null,
  };
}

/**
 * Parse a Cosmostation vault from any WalletInput form. Accepts:
 *   - a top-level `encryptedMnemonic` (single-account export), and/or
 *   - a `userAccounts` array (chrome.storage.local dump shape), and/or
 *   - a top-level `comparisonPasswordHash`.
 * Throws when no encryptedMnemonic can be found anywhere.
 */
export function parseCosmostationVault(input: WalletInput): CosmostationVaultParams {
  const text = inputToText(input);
  let raw: unknown;
  try {
    raw = JSON.parse(text);
  } catch {
    throw new Error("Cosmostation vault is not valid JSON");
  }
  if (!isPlainObject(raw)) {
    throw new Error("Cosmostation vault JSON must be an object");
  }

  const accounts: CosmostationAccount[] = [];
  const topLevel = normalizeAccount(raw);
  if (topLevel) accounts.push(topLevel);
  if (Array.isArray(raw.userAccounts)) {
    for (const entry of raw.userAccounts) {
      const account = normalizeAccount(entry);
      if (account) accounts.push(account);
    }
  }
  if (accounts.length === 0) {
    throw new Error("Cosmostation vault has no encryptedMnemonic field");
  }

  const hash = raw.comparisonPasswordHash;
  return {
    accounts,
    comparisonPasswordHash:
      typeof hash === "string" && hash.length > 0 ? hash.toLowerCase() : null,
  };
}