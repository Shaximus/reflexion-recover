// Electrum wallet plugin.
//
// Implements the shared WalletPlugin contract for Electrum Bitcoin wallets whose
// encrypted keystore secret is stored in the wallet JSON (`~/.electrum/wallets/
// default_wallet`).
//
//   parse()   -> parse the JSON, DETECT the scheme (modern / keystore / legacy),
//                normalize the modern `crypto` blob into Buffers
//   verify()  -> FAST-PATH: PBKDF2-HMAC-SHA512 + HMAC-SHA256 MAC check (modern),
//                constant-time, no throw. Older schemes -> { found: false }.
//   decrypt() -> AES-256-CBC-decrypt the modern `c` field, recover the keystore
//                secret (xprv / seed / mnemonic) and derive a BIP-44 address
//                offline. Older schemes -> empty result (route to hashcat).
//
// OFFLINE ONLY. No network calls. Address derivation is from the recovered key
// material, never a chain query. The GPU fast-path is hashcat `-m 16600`
// (Salt-Type 1 = the modern scheme this plugin implements; see the README).

import { mnemonicToSeedSync } from "bip39";
import { Slip10, Slip10Curve, stringToPath } from "@cosmjs/crypto";
import { secp256k1 } from "@noble/curves/secp256k1";
import { address as btcAddress, crypto as btcCrypto } from "bitcoinjs-lib";
import type {
  DecryptionResult,
  WalletInput,
  WalletParams,
  WalletPlugin,
  WalletType,
  VerifyResult,
} from "../../types/wallet.js";
import { formatElectrum } from "../../crack/hashcat-bridge.js";
import { verify as verifyModern, decrypt as decryptModern } from "./kdf.js";
import {
  parseElectrumWallet,
  type ElectrumWalletParams,
} from "./wallet-parser.js";

/** The default BIP-44 Bitcoin (coin type 0) derivation path. */
const BTC_PATH = "m/44'/0'/0'/0/0";

/** Read the normalized params back out of a WalletParams from parse(). */
function readParams(params: WalletParams): ElectrumWalletParams {
  return params.params as unknown as ElectrumWalletParams;
}

/**
 * Derive a legacy P2PKH + native SegWit address from a recovered mnemonic, fully
 * offline via bip39 + SLIP-10 (Secp256k1) + @noble + bitcoinjs-lib. This is the
 * SAME chain the core verifier uses for the "btc" re-derivation. Returns [] for
 * an invalid mnemonic / derivation failure (a wrong password surfaces here).
 */
function deriveBtcAddresses(mnemonic: string | null): { chain: string; address: string }[] {
  const out: { chain: string; address: string }[] = [];
  if (!mnemonic) return out;
  try {
    const seed = mnemonicToSeedSync(mnemonic, "");
    const priv = Slip10.derivePath(
      Slip10Curve.Secp256k1,
      seed,
      stringToPath(BTC_PATH)
    ).privkey;
    const pubkey = secp256k1.getPublicKey(priv, true); // compressed 33 bytes
    const hash160 = btcCrypto.hash160(Buffer.from(pubkey));
    // Legacy P2PKH (mainnet version 0x00).
    out.push({ chain: "bitcoin", address: btcAddress.toBase58Check(hash160, 0x00) });
    // Native SegWit P2WPKH (bc1...).
    out.push({ chain: "bitcoin-segwit", address: btcAddress.toBech32(hash160, 0, "bc") });
  } catch {
    // Invalid mnemonic / derivation -> no addresses (a wrong password surfaces here).
  }
  return out;
}

/** Parse the decrypted plaintext as a JSON keystore-secret object. {} on failure. */
function parseSecret(buf: Buffer): Record<string, unknown> {
  try {
    const parsed: unknown = JSON.parse(buf.toString("utf8"));
    return parsed && typeof parsed === "object" && !Array.isArray(parsed)
      ? (parsed as Record<string, unknown>)
      : {};
  } catch {
    // AES-CBC never fails to decrypt a wrong key; the bytes just decode to
    // garbage. A wrong password surfaces here as invalid JSON.
    return {};
  }
}

/** A safe, non-sensitive DecryptionResult for an unsupported / wrong-password case. */
function emptyResult(
  password: string,
  walletType: WalletType,
  note: Record<string, unknown>
): DecryptionResult {
  return {
    password,
    walletType,
    mnemonic: null,
    privateKeys: [],
    xprv: null,
    addresses: [],
    raw: { supported: false, ...note },
  };
}

export class ElectrumPlugin implements WalletPlugin {
  readonly type: WalletType = "electrum";
  readonly displayName = "Electrum (Bitcoin wallet)";

  /**
   * Parse the JSON, detect the scheme, and normalize it. Throws if the input is
   * not valid Electrum JSON.
   */
  parse(input: WalletInput): WalletParams {
    const params = parseElectrumWallet(input);
    return {
      walletType: "electrum",
      params: params as unknown as Record<string, unknown>,
    };
  }

  /**
   * FAST-PATH verification (modern scheme only). Recomputes the HMAC-SHA256 MAC
   * and compares it with constant-time equality. MUST NOT throw — returns
   * { found: false } on any error, or when the wallet is a non-modern scheme.
   */
  verify(password: string, params: WalletParams): VerifyResult {
    try {
      const wp = readParams(params);
      if (wp.scheme !== "modern" || !wp.salt || !wp.cipher || !wp.iv || !wp.mac) {
        return { found: false };
      }
      return {
        found: verifyModern(password, {
          iterations: wp.iterations,
          salt: wp.salt,
          cipher: wp.cipher,
          iv: wp.iv,
          mac: wp.mac,
        }),
      };
    } catch {
      return { found: false };
    }
  }

  /**
   * FULL decryption (modern scheme). Recovers the keystore secret (xprv /
   * mnemonic / seed), derives a BIP-44 address offline, and returns the result.
   * Older schemes (legacy / keystore) are documented but deferred to the hashcat
   * fast-path and return an empty (non-throwing) result. Defensive against a
   * wrong password: garbage plaintext yields empty fields.
   */
  decrypt(password: string, params: WalletParams): DecryptionResult {
    const wp = readParams(params);
    if (wp.scheme !== "modern" || !wp.salt || !wp.cipher || !wp.iv) {
      // Older schemes: detected, but verify/decrypt is not implemented here.
      return emptyResult(password, "electrum", {
        scheme: wp.scheme,
        walletType: wp.walletType,
        keystoreType: wp.keystoreType,
      });
    }

    try {
      const secret = parseSecret(
        decryptModern(password, {
          iterations: wp.iterations,
          salt: wp.salt,
          cipher: wp.cipher,
          iv: wp.iv,
          mac: wp.mac!,
        })
      );

      const xprv = typeof secret.xprv === "string" ? secret.xprv : null;
      const mnemonic = typeof secret.mnemonic === "string" ? secret.mnemonic : null;
      const addresses = deriveBtcAddresses(mnemonic);

      return {
        password,
        walletType: "electrum",
        mnemonic,
        privateKeys: [],
        xprv,
        addresses,
        raw: {
          scheme: "modern",
          cryptoType: wp.cryptoType,
          walletType: wp.walletType,
          keystoreType: wp.keystoreType,
        },
      };
    } catch {
      // Defensive: a wrong password that nonetheless slips a MAC check must not
      // throw here either.
      return emptyResult(password, "electrum", { scheme: "modern" });
    }
  }

  /**
   * GPU offload via hashcat mode 16600 (Electrum, Salt-Type 1 = the modern
   * scheme). Returns null when the wallet is not the modern scheme or the
   * crypto record lacks salt/mac — the caller then falls back to CPU.
   */
  hashcatLine(params: WalletParams): { mode: number; line: string } | null {
    const wp = readParams(params);
    if (!wp.salt || !wp.mac) return null;
    return {
      mode: 16600,
      line: formatElectrum(wp.salt, wp.mac),
    };
  }
}
