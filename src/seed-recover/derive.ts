// Address derivation from a BIP-39 seed.
//
// OFFLINE ONLY: this module performs NO network calls — every address is
// computed from local crypto (no blockchain API, no DNS).
//
// Derives the standard first-N address indices for the supported coins:
//   btc     -> BIP-44 legacy, BIP-49 nested-segwit, BIP-84 native-segwit
//              (bitcoinjs-lib payments + the `bip32` factory on tiny-secp256k1);
//              BIP-86 taproot is also available via deriveBtcAddress() (used by
//              the path scanner in path-scanner.ts)
//   eth     -> BIP-44 m/44'/60'/0'/0/i (ethers v6 HDNodeWallet)
//   cosmos  -> BIP-44 m/44'/118'/0'/0/i — the EXACT Slip10 + bech32 pattern
//              the Keplr plugin uses (src/plugins/keplr/plugin.ts):
//              @cosmjs/crypto Slip10 privkey -> compressed pubkey ->
//              @cosmjs/amino pubkeyToAddress("cosmos").

import { HDNodeWallet } from "ethers";
import { Slip10, Slip10Curve, stringToPath } from "@cosmjs/crypto";
import { pubkeyToAddress } from "@cosmjs/amino";
import { BIP32Factory, type BIP32API, type BIP32Interface } from "bip32";
import * as secp256k1 from "tiny-secp256k1";
import * as bitcoin from "bitcoinjs-lib";

/** One derived address: where it came from and how it is encoded. */
export interface DerivedAddress {
  /** The BIP-32 derivation path, e.g. "m/84'/0'/0'/0/0". */
  path: string;
  /** The derived address string. */
  address: string;
  /** Encoding family, e.g. "legacy", "native-segwit", "cosmos-bech32". */
  format: string;
}

/** Coins this module can derive addresses for. */
export const SUPPORTED_COINS = ["btc", "eth", "cosmos"] as const;
export type SupportedCoin = (typeof SUPPORTED_COINS)[number];

/** Default number of address indices derived per path (brief A3). */
const DEFAULT_COUNT = 5;

/** Validate a coin name against {@link SUPPORTED_COINS}; throws on unknown. */
export function validateCoin(coin: string): SupportedCoin {
  if ((SUPPORTED_COINS as readonly string[]).includes(coin)) {
    return coin as SupportedCoin;
  }
  throw new Error(
    `seed-recover: unsupported coin "${coin}" — supported: ${SUPPORTED_COINS.join(", ")}`
  );
}

// bip32 v5's BIP32Factory takes the elliptic backend explicitly. tiny-secp256k1
// v2 is WASM-based (no native build step) and its export surface is exactly the
// TinySecp256k1Interface bip32 expects — verified against BIP-32 test vector 1.
let bip32Api: BIP32API | null = null;
function getBip32(): BIP32API {
  if (bip32Api === null) {
    bip32Api = BIP32Factory(secp256k1 as unknown as Parameters<typeof BIP32Factory>[0]);
  }
  return bip32Api;
}

/** The BTC address formats {@link deriveBtcAddress} can produce. */
export type BtcAddressFormat = "legacy" | "nested-segwit" | "native-segwit" | "taproot";

/** Mainnet BTC BIP-32 root node for a seed (bip32 + tiny-secp256k1). */
export function btcRootNode(seed: Buffer): BIP32Interface {
  return getBip32().fromSeed(seed, bitcoin.networks.bitcoin);
}

/**
 * Derive ONE BTC address from a root node at one BIP-32 path.
 * "taproot" is BIP-86: single-key key-path spend, where the output key is the
 * BIP-341 tweak of the x-only internal key (bitcoinjs-lib payments.p2tr).
 */
export function deriveBtcAddress(
  root: BIP32Interface,
  path: string,
  format: BtcAddressFormat
): DerivedAddress {
  const network = bitcoin.networks.bitcoin;
  const pubkey = Buffer.from(root.derivePath(path).publicKey);
  switch (format) {
    case "legacy":
      return {
        path,
        format,
        address: bitcoin.payments.p2pkh({ pubkey, network }).address ?? "",
      };
    case "nested-segwit":
      return {
        path,
        format,
        address:
          bitcoin.payments.p2sh({
            redeem: bitcoin.payments.p2wpkh({ pubkey, network }),
            network,
          }).address ?? "",
      };
    case "native-segwit":
      return {
        path,
        format,
        address: bitcoin.payments.p2wpkh({ pubkey, network }).address ?? "",
      };
    case "taproot":
      // p2tr needs the secp256k1 ECC backend registered on bitcoinjs-lib.
      bitcoin.initEccLib(secp256k1 as unknown as Parameters<typeof bitcoin.initEccLib>[0]);
      return {
        path,
        format,
        address:
          bitcoin.payments.p2tr({ internalPubkey: pubkey.subarray(1, 33), network }).address ??
          "",
      };
  }
}

/** Derive the first `count` BTC addresses across BIP-44/49/84 paths. */
function deriveBtc(seed: Buffer, count: number): DerivedAddress[] {
  const root = btcRootNode(seed);
  const out: DerivedAddress[] = [];
  for (let i = 0; i < count; i++) {
    out.push(deriveBtcAddress(root, `m/44'/0'/0'/0/${i}`, "legacy"));
    out.push(deriveBtcAddress(root, `m/49'/0'/0'/0/${i}`, "nested-segwit"));
    out.push(deriveBtcAddress(root, `m/84'/0'/0'/0/${i}`, "native-segwit"));
  }
  return out;
}

/** ETH root wallet for a seed (ethers v6 HDNodeWallet). */
export function ethRootNode(seed: Buffer): HDNodeWallet {
  return HDNodeWallet.fromSeed(seed);
}

/** Derive ONE ETH address from a root wallet at one BIP-32 path. */
export function deriveEthAddress(root: HDNodeWallet, path: string): DerivedAddress {
  return { path, address: root.derivePath(path).address, format: "eth-secp256k1" };
}

/** Derive the first `count` ETH addresses (BIP-44, ethers v6 HDNodeWallet). */
function deriveEth(seed: Buffer, count: number): DerivedAddress[] {
  const root = ethRootNode(seed);
  const out: DerivedAddress[] = [];
  for (let i = 0; i < count; i++) {
    out.push(deriveEthAddress(root, `m/44'/60'/0'/0/${i}`));
  }
  return out;
}

/**
 * Derive ONE Cosmos address at one BIP-32 path — the exact Slip10 + bech32
 * pattern from the Keplr plugin.
 */
export function deriveCosmosAddressAt(seed: Buffer, path: string): DerivedAddress {
  // Exact Slip10 + bech32 pattern from the Keplr plugin.
  const derived = Slip10.derivePath(Slip10Curve.Secp256k1, seed, stringToPath(path));
  const compressed = secp256k1.pointFromScalar(derived.privkey, true);
  if (compressed === null) {
    throw new Error(`seed-recover: failed to derive pubkey at ${path}`);
  }
  return {
    path,
    address: pubkeyToAddress(
      { type: "tendermint/PubKeySecp256k1", value: Buffer.from(compressed).toString("base64") },
      "cosmos"
    ),
    format: "cosmos-bech32",
  };
}

/** Derive the first `count` Cosmos addresses (BIP-44 coin type 118). */
function deriveCosmos(seed: Buffer, count: number): DerivedAddress[] {
  const out: DerivedAddress[] = [];
  for (let i = 0; i < count; i++) {
    out.push(deriveCosmosAddressAt(seed, `m/44'/118'/0'/0/${i}`));
  }
  return out;
}

/**
 * Derive the first `count` addresses for a coin from a BIP-39 seed.
 * Returns all standard derivation paths for that coin (brief A3 table).
 *
 * @param seed  the BIP-39 seed (mnemonicToSeedSync output)
 * @param coin  btc | eth | cosmos
 * @param count number of address indices per path (default 5)
 */
export function deriveAddresses(
  seed: Buffer,
  coin: string,
  count: number = DEFAULT_COUNT
): DerivedAddress[] {
  const validated = validateCoin(coin);
  switch (validated) {
    case "btc":
      return deriveBtc(seed, count);
    case "eth":
      return deriveEth(seed, count);
    case "cosmos":
      return deriveCosmos(seed, count);
  }
}

/**
 * Normalize an address for comparison (brief A3): BTC is case-sensitive;
 * ETH (checksummed vs lowercase) and Cosmos (lowercase bech32) are compared
 * case-insensitively.
 */
export function normalizeAddress(coin: string, address: string): string {
  const trimmed = address.trim();
  const lower = coin.trim().toLowerCase();
  if (lower === "eth" || lower === "cosmos") return trimmed.toLowerCase();
  return trimmed;
}

/** Case-normalized equality between a derived address and the known address. */
export function matchesAddress(derived: string, known: string, coin: string): boolean {
  return normalizeAddress(coin, derived) === normalizeAddress(coin, known);
}