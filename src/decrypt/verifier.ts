// Independent secondary verification (guide §5.7).
//
// A decrypted result is NEVER trusted on its own. This module takes a
// recovered mnemonic and INDEPENDENTLY re-derives the address it should map to
// (from the standard BIP-44 path for the wallet type) and compares it against a
// CLIENT-PROVIDED expected address with constant-time equality. The whole point
// is to catch a wrong password that somehow produced a "valid-looking"
// mnemonic: such a result fails this re-derivation gate.
//
// OFFLINE ONLY. Address re-derivation is pure local crypto
// (bip39 -> seed -> Slip10/secp256k1 -> address). It NEVER queries a blockchain
// API or the internet. The comparison target is the client-provided address,
// not a network lookup.
//
// No sensitive material (mnemonic / private key) is written to logs; the
// derivation buffers are short-lived and the module holds no state.

import { mnemonicToSeedSync } from "bip39";
import { pubkeyToAddress } from "@cosmjs/amino";
import { Slip10, Slip10Curve, stringToPath } from "@cosmjs/crypto";
import { secp256k1 } from "@noble/curves/secp256k1";
import { address as btcAddress, crypto as btcCrypto } from "bitcoinjs-lib";
import { HDNodeWallet } from "ethers";
import type { DecryptionResult, WalletType } from "../types/wallet.js";
import { constantTimeEqual } from "../utils/crypto-helpers.js";

/** Result of the independent secondary verification (guide §5.7). */
export interface VerificationResult {
  /** True ONLY if an address re-derived from the recovered mnemonic matches the
   *  client-provided expected address under constant-time comparison. */
  verified: boolean;
  /** Human-readable explanation (never contains the mnemonic or a private key). */
  details: string;
}

/**
 * The three BIP-44 chains we can independently re-derive. Each maps a
 * wallet type to a derivation plan (chain, path, kind).
 */
type DerivationKind = "cosmos" | "btc" | "eth";

interface DerivationPlan {
  chain: string;
  path: string;
  kind: DerivationKind;
}

/** BIP-44 derivation paths for the supported chains. */
const PATHS = {
  cosmos: "m/44'/118'/0'/0/0",
  btc: "m/44'/0'/0'/0/0",
  eth: "m/44'/60'/0'/0/0",
} as const;

/**
 * Map a wallet type to its BIP-44 re-derivation plan. Wallet types with no
 * standard mnemonic-based BIP-44 path (e.g. a single-key BIP-38, or unknown)
 * return null — the verifier cannot re-derive an address for them and MUST
 * therefore report `verified: false` rather than a false pass.
 */
function planForWalletType(walletType: WalletType): DerivationPlan | null {
  switch (walletType) {
    case "keplr":
      return { chain: "cosmos", path: PATHS.cosmos, kind: "cosmos" };
    case "bitcoin-core":
    case "electrum":
      return { chain: "btc", path: PATHS.btc, kind: "btc" };
    case "metamask":
      return { chain: "eth", path: PATHS.eth, kind: "eth" };
    default:
      // bip38 / aegis / unknown / anything else: no mnemonic->BIP-44 re-derivation.
      return null;
  }
}

/**
 * Whether a wallet type supports the mnemonic→address re-derivation gate.
 * False for types with no BIP-44 mnemonic path (bip38, aegis, unknown) — for
 * AEAD-tagged vaults like Aegis the GCM tag is itself the proof of password.
 */
export function canIndependentlyVerify(walletType: WalletType): boolean {
  return planForWalletType(walletType) !== null;
}

/**
 * Derive the compressed secp256k1 public key at `path` from a mnemonic, using
 * the same BIP-39 seed as the wallet (empty passphrase). Shared by the cosmos
 * and btc re-derivation paths. Returns null on any failure.
 */
function deriveCompressedPubkey(mnemonic: string, plan: DerivationPlan): Buffer | null {
  try {
    const seed = mnemonicToSeedSync(mnemonic, "");
    const priv = Slip10.derivePath(
      Slip10Curve.Secp256k1,
      seed,
      stringToPath(plan.path)
    ).privkey;
    // `priv` is a Uint8Array; @noble/curves accepts it directly.
    const pubkey = secp256k1.getPublicKey(priv, true);
    return Buffer.from(pubkey);
  } catch {
    return null;
  }
}

/**
 * Re-derive the address that `mnemonic` maps to under the given plan.
 * This is the CORE of the independent check: the same mnemonic fed through the
 * standard derivation must yield the address the client owns.
 *
 * @returns the derived address string, or null if derivation fails.
 */
function deriveAddress(mnemonic: string, plan: DerivationPlan): string | null {
  try {
    switch (plan.kind) {
      case "cosmos": {
        const pubkey = deriveCompressedPubkey(mnemonic, plan);
        if (!pubkey) return null;
        // Keplr stores the compressed cosmos pubkey; re-deriving from the
        // mnemonic must reproduce the same base64 pubkey -> same cosmos address.
        const value = pubkey.toString("base64");
        return pubkeyToAddress(
          { type: "tendermint/PubKeySecp256k1", value },
          "cosmos"
        );
      }
      case "btc": {
        const pubkey = deriveCompressedPubkey(mnemonic, plan);
        if (!pubkey) return null;
        // Legacy P2PKH (mainnet version 0x00) for BIP-44 m/44'/0'/0'/0/0.
        return btcAddress.toBase58Check(btcCrypto.hash160(pubkey), 0x00);
      }
      case "eth": {
        const seed = mnemonicToSeedSync(mnemonic, "");
        const wallet = HDNodeWallet.fromSeed(seed).derivePath(plan.path);
        return wallet.address;
      }
    }
  } catch {
    return null;
  }
}

/**
 * Public helper: re-derive an address for a mnemonic + wallet type.
 * Exposed so a caller (or a test) can produce the CLIENT-SIDE expected address
 * it already knows, purely offline. The verification below uses the SAME
 * deterministic derivation, so the two agree only when the mnemonic is genuine.
 */
export function deriveAddressForMnemonic(
  mnemonic: string,
  walletType: WalletType
): string | null {
  const plan = planForWalletType(walletType);
  if (!plan) return null;
  return deriveAddress(mnemonic, plan);
}

/**
 * INDEPENDENT secondary verification (guide §5.7).
 *
 * Re-derives the address from the recovered `result.mnemonic` using the
 * standard BIP-44 path for `result.walletType`, then compares it to the
 * client-provided `expectedAddress` with constant-time equality.
 *
 * @param result         the decryption result (must carry a mnemonic)
 * @param expectedAddress a client-provided address to confirm against
 * @returns `{ verified: false, details: "address mismatch — possible false positive" }`
 *          on any mismatch, and `verified: true` only on an exact match.
 */
export function verify(
  result: DecryptionResult,
  expectedAddress: string
): VerificationResult {
  // 1. A re-derivation gate is meaningless without a recovered mnemonic.
  if (!result.mnemonic) {
    return {
      verified: false,
      details: "no mnemonic recovered — cannot independently re-derive an address",
    };
  }

  // 2. The wallet type must map to a re-derivable BIP-44 chain.
  const plan = planForWalletType(result.walletType);
  if (!plan) {
    return {
      verified: false,
      details: `cannot independently re-derive an address for wallet type "${result.walletType}"`,
    };
  }

  // 3. Independently re-derive the address from the recovered mnemonic.
  const derived = deriveAddress(result.mnemonic, plan);
  if (!derived) {
    return {
      verified: false,
      details: "re-derivation failed — cannot confirm recovery (invalid mnemonic or unsupported chain)",
    };
  }

  // 4. Constant-time comparison against the client-provided expected address.
  //    `constantTimeEqual` returns false on a length mismatch, so a wrong
  //    address (or a wrong chain that produces a differently-shaped address)
  //    is rejected without leaking a timing side channel.
  const match = constantTimeEqual(
    Buffer.from(expectedAddress, "utf8"),
    Buffer.from(derived, "utf8")
  );
  if (!match) {
    return {
      verified: false,
      details: "address mismatch — possible false positive",
    };
  }

  return {
    verified: true,
    details: `independent re-derivation (${plan.chain} @ ${plan.path}) matches client-provided address`,
  };
}
