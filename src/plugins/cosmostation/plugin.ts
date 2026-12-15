// Cosmostation extension wallet plugin.
//
// Cosmostation (Cosmos browser extension, sunsetting wallet services from
// Sept 2026) stores each account's mnemonic as CryptoJS.AES(mnemonic,
// password) — the OpenSSL EVP_BytesToKey-MD5 / AES-256-CBC envelope — with a
// hex sha512(password) comparison hash and a hex sha512(mnemonic) restore
// string alongside. This plugin cracks the password and recovers the mnemonic.
//
//   parse()   -> normalize the vault JSON (top-level or userAccounts[] shape)
//   verify()  -> sha512(password) vs comparisonPasswordHash, else trial-decrypt
//   decrypt() -> EVP_BytesToKey-MD5 + AES-256-CBC, restore-string confirmed
//
// OFFLINE ONLY. No network calls, no chain queries.

import type {
  DecryptionResult,
  VerifyResult,
  WalletInput,
  WalletParams,
  WalletPlugin,
} from "../../types/wallet.js";
import {
  parseCosmostationVault,
  type CosmostationVaultParams,
} from "./vault-parser.js";
import { verify, decryptMnemonics } from "./kdf.js";

function readVault(params: WalletParams): CosmostationVaultParams {
  return params.params as unknown as CosmostationVaultParams;
}

export class CosmostationPlugin implements WalletPlugin {
  readonly type = "cosmostation" as const;
  readonly displayName = "Cosmostation (Cosmos extension)";

  parse(input: WalletInput): WalletParams {
    const vault = parseCosmostationVault(input);
    return {
      walletType: "cosmostation",
      params: vault as unknown as Record<string, unknown>,
    };
  }

  /**
   * FAST-PATH verification: sha512(password) vs the stored comparison hash,
   * falling back to a trial-decrypt + restore-string oracle. Never throws.
   */
  verify(password: string, params: WalletParams): VerifyResult {
    try {
      return { found: verify(password, readVault(params)) };
    } catch {
      return { found: false };
    }
  }

  /**
   * FULL decryption: recovers the mnemonics of every account that decrypts
   * with the password. The first is reported as `mnemonic`; additional
   * accounts ride in `privateKeys` (also terminal-only via reportSecret).
   */
  decrypt(password: string, params: WalletParams): DecryptionResult {
    const vault = readVault(params);
    const mnemonics = decryptMnemonics(password, vault);

    // Non-sensitive structural summary only — mnemonics stay out of `raw`.
    const raw: Record<string, unknown> = {
      accountCount: vault.accounts.length,
      decryptedCount: mnemonics.length,
      accountNames: vault.accounts.map((a) => a.name),
    };

    return {
      password,
      walletType: "cosmostation",
      mnemonic: mnemonics[0] ?? null,
      privateKeys: mnemonics.slice(1),
      xprv: null,
      addresses: [],
      raw,
    };
  }

  /**
   * No hashcat mode: the KDF is a single MD5 (EVP_BytesToKey, 1 iteration),
   * which the CPU path evaluates in microseconds — GPU offload buys nothing.
   * TODO(hashcat): a CryptoJS-envelope mode would only pay off for huge
   * wordlists; none of the documented modes matches this exact scheme.
   */
  hashcatLine(_params: WalletParams): { mode: number; line: string } | null {
    return null;
  }
}