// BIP-38 encrypted paper-wallet plugin.
//
// Implements the shared WalletPlugin contract for BIP-38 passphrase-protected
// private keys — the `6P...` Base58Check strings used on paper wallets /
// physical Bitcoin. The format is the DEPLOYED BIP-38 (bitcoin/bips),
// implemented and validated in kdf.ts against the spec's reference vectors.
//
//   parse()   -> Base58Check-decode the `6P...` string into its fields
//   verify()  -> scrypt + AES + re-derive the address, check the addresshash
//   decrypt() -> recover the 32-byte private key + the derived address
//
// BIP-38 is INHERENTLY SLOW (scrypt N=16384, r=8, p=8, ~0.3-1s/attempt); there
// is no cheaper fast-path check because the verification hash is derived from
// the decrypted key. The GPU offload is hashcat `-m 11700` (raw scrypt); see
// src/crack/hashcat-bridge.ts and the README.
//
// OFFLINE ONLY. No network calls. Address derivation is offline (secp256k1 +
// RIPEMD160), never a chain query.

import type {
  DecryptionResult,
  WalletInput,
  WalletParams,
  WalletPlugin,
  WalletType,
  VerifyResult,
} from "../../types/wallet.js";
import { parseBip38, type ParsedBip38 } from "./key-parser.js";
import {
  DEFAULT_SCRYPT,
  decryptBip38,
  deriveBitcoinAddress,
  verifyBip38,
  type ScryptParams,
} from "./kdf.js";

/** Read the concrete parsed fields out of a WalletParams produced by parse(). */
function readParsed(params: WalletParams): ParsedBip38 {
  return params.params as unknown as ParsedBip38;
}

/**
 * Normalize a WalletInput into the `6P...` text. BIP-38 keys are text; a
 * buffer is treated as its UTF-8 string. A path is not supported here (the
 * caller should read the file first) — buffer/text are the expected inputs.
 */
function resolveText(input: WalletInput): string {
  if (input.kind === "text") return input.text;
  if (input.kind === "buffer") return input.data.toString("utf8").trim();
  throw new Error("Bip38Plugin.parse: only buffer/text inputs are supported (got path)");
}

export interface Bip38PluginOptions {
  /** Override the scrypt cost (defaults to the real N=16384). Tests use low N. */
  scrypt?: Partial<ScryptParams>;
}

export class Bip38Plugin implements WalletPlugin {
  readonly type: WalletType = "bip38";
  readonly displayName = "BIP-38 encrypted paper wallet";

  private readonly scrypt: ScryptParams;

  constructor(opts?: Bip38PluginOptions) {
    this.scrypt = {
      N: DEFAULT_SCRYPT.N,
      r: DEFAULT_SCRYPT.r,
      p: DEFAULT_SCRYPT.p,
      ...opts?.scrypt,
    };
  }

  /** Extract verification parameters from a `6P...` BIP-38 string. */
  parse(input: WalletInput): WalletParams {
    const text = resolveText(input);
    const parsed = parseBip38(text);
    return {
      walletType: "bip38",
      params: parsed as unknown as Record<string, unknown>,
    };
  }

  /**
   * FAST-PATH verification (still slow: scrypt N=16384). Recovers the private
   * key, re-derives the Bitcoin address, and checks the addresshash matches.
   * MUST NOT throw on a wrong password — returns { found: false }.
   */
  verify(password: string, params: WalletParams): VerifyResult {
    try {
      const parsed = readParsed(params);
      return { found: verifyBip38(password, parsed, this.scrypt) };
    } catch {
      return { found: false };
    }
  }

  /**
   * FULL decryption. Recovers the 32-byte private key and derives the Bitcoin
   * address offline. Defensive against a wrong password (returns empty keys).
   */
  decrypt(password: string, params: WalletParams): DecryptionResult {
    const result: DecryptionResult = {
      password,
      walletType: "bip38",
      mnemonic: null,
      privateKeys: [],
      xprv: null,
      addresses: [],
      raw: {
        // Non-sensitive structural fields only.
        walletType: "bip38",
        version: readParsed(params).version,
        compressed: readParsed(params).compressed,
        ecMultiply: readParsed(params).ecMultiply,
        scrypt: this.scrypt,
      },
    };

    try {
      const parsed = readParsed(params);
      if (parsed.ecMultiply) {
        // EC-multiplied keys cannot be recovered from the passphrase alone.
        return result;
      }
      const privKey = decryptBip38(password, parsed, this.scrypt);
      if (privKey.length !== 32) return result;

      result.privateKeys.push(privKey.toString("hex"));

      // Derive both the flag-specified and the standard uncompressed address.
      const addr = deriveBitcoinAddress(privKey, parsed.compressed);
      if (addr) result.addresses.push({ chain: "bitcoin", address: addr });
    } catch {
      // Wrong password / malformed key: return the empty result (no throw).
    }

    return result;
  }

  /**
   * BIP-38's hashcat mode is raw scrypt and needs the full AES + addresshash
   * re-verification, so it is only ever a pre-filter — not implemented yet.
   */
  hashcatLine(_params: WalletParams): { mode: number; line: string } | null {
    // TODO: implement scrypt pre-filter with mode 8900
    return null;
  }
}
