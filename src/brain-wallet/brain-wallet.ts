// Brain-wallet crypto core: SHA256(passphrase) as the raw private key, plus
// address derivation across every standard format (brief D2).
//
// OFFLINE ONLY: pure local crypto — no network calls anywhere.
//
// Split from engine.ts so the worker-thread verifier and the engine share the
// exact same core without a circular import (same discipline as
// src/seed-recover/derive.ts vs the passphrase engine/worker split).

import { createHash } from "node:crypto";

import { SigningKey, computeAddress } from "ethers";
import * as secp256k1 from "tiny-secp256k1";
import * as bitcoin from "bitcoinjs-lib";

/**
 * The secp256k1 group order n. A private key must be in [1, n-1]; SHA256
 * outputs land outside that window with probability ~2^-128 (only the all-
 * zeros and >= n values are invalid).
 */
const SECP256K1_ORDER = 0xfffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141n;

/** True iff `key` is a valid secp256k1 scalar: in [1, n-1]. */
export function isKeyInRange(key: Buffer): boolean {
  if (key.length !== 32) return false;
  const value = BigInt(`0x${key.toString("hex")}`);
  return value >= 1n && value < SECP256K1_ORDER;
}

/**
 * THE brain-wallet KDF (brief D2): SHA256(passphrase, utf8) as the raw 32-byte
 * private key. No salt, no iterations — the passphrase is the wallet.
 */
export function brainWalletKey(passphrase: string): Buffer {
  return createHash("sha256").update(passphrase, "utf8").digest();
}

/** One derived address: which encoding family it came from. */
export interface BrainWalletAddress {
  /** Encoding family, e.g. "legacy-uncompressed", "native-segwit". */
  format: string;
  /** The derived address string. */
  address: string;
}

/**
 * Derive EVERY standard brain-wallet address from a raw private key.
 *
 * BTC: P2PKH from BOTH public-key encodings (old brain wallets predate
 * compressed-key defaults — the canonical "correct horse battery staple"
 * example is the uncompressed one), plus P2WPKH and P2SH-P2WPKH from the
 * compressed key (bech32 witness programs require compression). ONE point
 * multiplication per encoding; all formats derive from that same point.
 * ETH: SigningKey -> computeAddress (ethers v6).
 */
export function deriveBrainWalletAddresses(key: Buffer, coin: string): BrainWalletAddress[] {
  if (!isKeyInRange(key)) {
    throw new Error(`brain-crack: private key is not in [1, n-1] — cannot derive addresses`);
  }
  if (coin === "eth") {
    const signingKey = new SigningKey(key);
    return [{ format: "eth-secp256k1", address: computeAddress(signingKey.publicKey) }];
  }
  const network = bitcoin.networks.bitcoin;
  const out: BrainWalletAddress[] = [];
  for (const compressed of [false, true]) {
    const point = secp256k1.pointFromScalar(key, compressed);
    if (point === null) {
      throw new Error("brain-crack: failed to derive public key from private key");
    }
    const pubkey = Buffer.from(point);
    out.push({
      format: compressed ? "legacy-compressed" : "legacy-uncompressed",
      address: bitcoin.payments.p2pkh({ pubkey, network }).address ?? "",
    });
    // bech32 witness programs are only valid for compressed pubkeys.
    if (compressed) {
      out.push({
        format: "native-segwit",
        address: bitcoin.payments.p2wpkh({ pubkey, network }).address ?? "",
      });
      out.push({
        format: "nested-segwit",
        address:
          bitcoin.payments.p2sh({
            redeem: bitcoin.payments.p2wpkh({ pubkey, network }),
            network,
          }).address ?? "",
      });
    }
  }
  return out;
}
