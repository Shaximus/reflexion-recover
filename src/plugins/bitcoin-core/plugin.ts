// Bitcoin Core wallet.dat plugin.
//
// Implements the shared WalletPlugin contract for Bitcoin Core wallets whose
// encrypted master key is stored in the `wallet.dat` `mkey` record.
//
//   parse()   -> extract the mkey (and any ckey) record from a JSON / SQLite /
//                BerkeleyDB (best-effort) wallet.dat
//   verify()  -> FAST-PATH: PBKDF2-HMAC-SHA512 checksum vs strMasterkeyChecksum
//   decrypt() -> recover the 32-byte master key, decrypt any ckey private keys,
//                and (optionally) derive a legacy + segwit address offline
//
// OFFLINE ONLY. No network calls. Address derivation is from the recovered key
// material, never a chain query. The GPU fast-path is hashcat `-m 11300`;
// see the README.

import {
  address as bsvAddress,
  crypto as bsvCrypto,
  networks as bsvNetworks,
} from "bitcoinjs-lib";
import { secp256k1 } from "@noble/curves/secp256k1";
import type {
  DecryptionResult,
  WalletInput,
  WalletParams,
  WalletPlugin,
  WalletType,
  VerifyResult,
} from "../../types/wallet.js";
import {
  decryptMasterKey,
  decryptPrivateKey,
  verify as verifyMkey,
  ZERO_IV,
} from "./kdf.js";
import { parseBitcoinCoreWallet, type BitcoinCoreWallet } from "./wallet-dat-parser.js";

/**
 * Read the parsed Bitcoin Core wallet back out of a WalletParams produced by
 * parse(). `WalletParams.params` is typed as `Record<string, unknown>`; the
 * concrete shape is our {@link BitcoinCoreWallet}.
 */
function readWallet(params: WalletParams): BitcoinCoreWallet {
  return params.params as unknown as BitcoinCoreWallet;
}

/**
 * Derive a legacy P2PKH and a native segwit (bech32) address from a recovered
 * 32-byte secp256k1 private key. Fully offline via bitcoinjs-lib + @noble.
 * Returns [] for an invalid key (wrong password) rather than throwing.
 */
function deriveBitcoinAddresses(privKey: Buffer): { chain: string; address: string }[] {
  const out: { chain: string; address: string }[] = [];
  try {
    // fromPrivateKey throws for a zero / out-of-range key -> caught below.
    const point = secp256k1.ProjectivePoint.fromPrivateKey(privKey);
    const pubkey = Buffer.from(point.toRawBytes(true)); // compressed 33-byte pubkey
    const hash160 = bsvCrypto.hash160(pubkey);

    // Legacy P2PKH (1...).
    out.push({
      chain: "bitcoin",
      address: bsvAddress.toBase58Check(hash160, bsvNetworks.bitcoin.pubKeyHash),
    });
    // Native SegWit P2WPKH (bc1...).
    out.push({
      chain: "bitcoin-segwit",
      address: bsvAddress.toBech32(hash160, 0, bsvNetworks.bitcoin.bech32),
    });
  } catch {
    // Invalid recovered key -> no addresses (a wrong password surfaces here).
  }
  return out;
}

export class BitcoinCorePlugin implements WalletPlugin {
  readonly type: WalletType = "bitcoin-core";
  readonly displayName = "Bitcoin Core (wallet.dat)";

  /**
   * Extract the mkey (and any ckey) record from a wallet.dat. Recognizes JSON,
   * SQLite, and (best-effort) BerkeleyDB. Throws if no mkey can be extracted.
   */
  parse(input: WalletInput): WalletParams {
    const wallet = parseBitcoinCoreWallet(input);
    return {
      walletType: "bitcoin-core",
      params: wallet as unknown as Record<string, unknown>,
    };
  }

  /**
   * FAST-PATH verification. Recomputes the PBKDF2-HMAC-SHA512 checksum over the
   * master-key salt and compares it to the stored checksum with constant-time
   * equality. MUST NOT throw on a wrong password — returns { found: false }.
   */
  verify(password: string, params: WalletParams): VerifyResult {
    try {
      const wallet = readWallet(params);
      return { found: verifyMkey(password, wallet.mkey) };
    } catch {
      return { found: false };
    }
  }

  /**
   * FULL decryption. Recovers the 32-byte master key, decrypts any ckey private
   * keys, and derives a legacy + segwit address for each (offline). Only called
   * after verify() succeeds, but is defensive against a wrong password.
   */
  decrypt(password: string, params: WalletParams): DecryptionResult {
    const wallet = readWallet(params);

    // Recover the master key. A wrong password yields a 32-byte garbage key
    // (AES-CBC never fails on length); the ckey decrypt then yields garbage and
    // deriveBitcoinAddresses() returns [] for it.
    const masterKey = decryptMasterKey(password, wallet.mkey, ZERO_IV);

    const privateKeys: string[] = [];
    const addresses: { chain: string; address: string }[] = [];

    for (const ckey of wallet.ckeys) {
      const privKey = decryptPrivateKey(masterKey, ckey, ckey.iv);
      if (privKey.length === 32) {
        privateKeys.push(privKey.toString("hex"));
        for (const addr of deriveBitcoinAddresses(privKey)) {
          addresses.push(addr);
        }
      }
    }

    // The master key IS the decrypted vault material; expose it in `raw`. The
    // recovered private keys + derived addresses are the spend-relevant output.
    const raw: Record<string, unknown> = {
      dbFormat: wallet.dbFormat,
      strEncryptSetting: wallet.mkey.strEncryptSetting,
      nDeriveIterations: wallet.mkey.nDeriveIterations,
      masterKey: masterKey.toString("hex"),
      masterKeyLength: masterKey.length,
      ckeyCount: wallet.ckeys.length,
    };

    return {
      password,
      walletType: "bitcoin-core",
      mnemonic: null,
      privateKeys,
      xprv: null,
      addresses,
      raw,
    };
  }

  /**
   * GPU offload (hashcat mode 11300) is NOT available for this plugin:
   * formatBitcoinCore() needs the mkey (encryptionKey, encryptionSalt,
   * iterations — all present) plus a ckey AND the ckey's public key for
   * verification. The parsed wallet shape (MkeyRecord / CkeyRecord) carries no
   * public key — pubkeys are only derived during decrypt() — so all five
   * arguments cannot be supplied and this returns null (CPU-only fallback).
   */
  hashcatLine(_params: WalletParams): { mode: number; line: string } | null {
    return null;
  }
}
