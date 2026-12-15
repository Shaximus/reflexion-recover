// Derivation path scanner (brief C2).
//
// OFFLINE ONLY: pure local crypto — no network calls, no blockchain queries.
// Derives addresses across ALL standard derivation paths for a BIP-39 seed
// (plus optional passphrase, already folded into the seed) so the user can
// check them against a block explorer manually.
//
// Reuses the Task A derivation primitives from derive.ts (btc/eth/cosmos);
// Solana adds Slip10Curve.Ed25519 + @noble/curves ed25519 pubkey + the repo's
// self-contained base58 (src/utils/base58.ts) — no new dependencies.
//
// Path-table interpretations (documented deviations from the brief's table):
//   - BTC formats: legacy / nested-segwit / native-segwit / taproot (BIP-86).
//   - "Ledger Live": the brief's base m/44'/60'/0' with the comment "Ledger
//     uses m/44'/60'/i'/0/0" — implemented as an account scan: for every
//     account i' in 0..(depth-1), derive `depth` addresses at
//     m/44'/60'/i'/0/j, j in 0..(depth-1). All paths are ethers-valid.
//   - The brief's duplicate "atom" entry is DROPPED: it repeats the cosmos
//     path m/44'/118'/0'/0 exactly, so it adds no addresses, only a second
//     group heading; the CLI coin filter has no "atom" value anyway.
//   - Solana: SLIP-10 defines NO normal (non-hardened) child derivation for
//     ed25519, and @cosmjs/crypto's Slip10 enforces that ("Normal keys are
//     not allowed with ed25519"), so address leaves are HARDENED:
//       - "BIP-44 Solana"            -> m/44'/501'/i'           (i = 0..depth-1)
//       - "BIP-44 Solana (Phantom)"  -> m/44'/501'/0'/0'/i'     (i = 0..depth-1)
//     A wallet that used a NON-hardened final index would derive different
//     keys — a known, documented limitation (no SLIP-10 route exists for it).
//     Slip10Curve.Ed25519 is pinned against the published SLIP-10 ed25519
//     test vector 1 in tests/unit/path-scanner.test.ts.

import { Slip10, Slip10Curve, stringToPath } from "@cosmjs/crypto";
import { ed25519 } from "@noble/curves/ed25519";

import { base58Encode } from "../utils/base58.js";
import {
  type DerivedAddress,
  type BtcAddressFormat,
  btcRootNode,
  deriveBtcAddress,
  ethRootNode,
  deriveEthAddress,
  deriveCosmosAddressAt,
} from "./derive.js";

/** Coins the path scanner can scan. */
export type ScanCoin = "btc" | "eth" | "cosmos" | "sol";

/** One scheme in the ALL_PATHS table. */
export interface PathScheme {
  /** Coin filter group this scheme belongs to. */
  coin: ScanCoin;
  /** Human-readable scheme name (table heading in the CLI output). */
  name: string;
}

/**
 * The full standard-path table (brief C2). Accounts are the levels up to and
 * including the last hardened index; address indices are appended per the
 * scheme's convention (see module comment for Ledger Live / Solana).
 */
export const ALL_PATHS: readonly PathScheme[] = [
  { coin: "btc", name: "BIP-44 Legacy" },
  { coin: "btc", name: "BIP-49 Nested SegWit" },
  { coin: "btc", name: "BIP-84 Native SegWit" },
  { coin: "btc", name: "BIP-86 Taproot" },
  { coin: "eth", name: "BIP-44 Ethereum" },
  { coin: "eth", name: "Ledger Live" },
  { coin: "cosmos", name: "BIP-44 Cosmos" },
  { coin: "sol", name: "BIP-44 Solana" },
  { coin: "sol", name: "BIP-44 Solana (Phantom)" },
];

/** Default number of address indices derived per path. */
const DEFAULT_DEPTH = 5;

/** One scheme's scan result: which scheme, and the addresses it produced. */
export interface PathScanGroup {
  coin: ScanCoin;
  scheme: string;
  addresses: DerivedAddress[];
}

/** Derive ONE Solana address: SLIP-10 ed25519 (hardened only) -> base58. */
function deriveSolAddress(seed: Buffer, path: string): DerivedAddress {
  const derived = Slip10.derivePath(Slip10Curve.Ed25519, seed, stringToPath(path));
  // For ed25519 the SLIP-10 private key IS the RFC 8032 seed; the address is
  // the base58 of its 32-byte public key.
  const pubkey = ed25519.getPublicKey(derived.privkey);
  return { path, address: base58Encode(Buffer.from(pubkey)), format: "ed25519-base58" };
}

/** Derive `depth` BTC addresses under one change-level base (brief C2 table). */
function deriveBtcScheme(
  seed: Buffer,
  base: string,
  format: BtcAddressFormat,
  depth: number
): DerivedAddress[] {
  const root = btcRootNode(seed);
  const out: DerivedAddress[] = [];
  for (let i = 0; i < depth; i++) {
    out.push(deriveBtcAddress(root, `${base}/${i}`, format));
  }
  return out;
}

function deriveScheme(seed: Buffer, scheme: PathScheme, depth: number): DerivedAddress[] {
  switch (scheme.name) {
    case "BIP-44 Legacy":
      return deriveBtcScheme(seed, "m/44'/0'/0'/0", "legacy", depth);
    case "BIP-49 Nested SegWit":
      return deriveBtcScheme(seed, "m/49'/0'/0'/0", "nested-segwit", depth);
    case "BIP-84 Native SegWit":
      return deriveBtcScheme(seed, "m/84'/0'/0'/0", "native-segwit", depth);
    case "BIP-86 Taproot":
      return deriveBtcScheme(seed, "m/86'/0'/0'/0", "taproot", depth);
    case "BIP-44 Ethereum": {
      const root = ethRootNode(seed);
      const out: DerivedAddress[] = [];
      for (let i = 0; i < depth; i++) {
        out.push(deriveEthAddress(root, `m/44'/60'/0'/0/${i}`));
      }
      return out;
    }
    case "Ledger Live": {
      // Ledger uses m/44'/60'/i'/0/j: scan accounts i' AND address indices j
      // over 0..(depth-1) (module comment documents this interpretation).
      const root = ethRootNode(seed);
      const out: DerivedAddress[] = [];
      for (let account = 0; account < depth; account++) {
        for (let i = 0; i < depth; i++) {
          out.push(deriveEthAddress(root, `m/44'/60'/${account}'/0/${i}`));
        }
      }
      return out;
    }
    case "BIP-44 Cosmos": {
      const out: DerivedAddress[] = [];
      for (let i = 0; i < depth; i++) {
        out.push(deriveCosmosAddressAt(seed, `m/44'/118'/0'/0/${i}`));
      }
      return out;
    }
    case "BIP-44 Solana": {
      // Address directly at the hardened account level: m/44'/501'/i'.
      const out: DerivedAddress[] = [];
      for (let i = 0; i < depth; i++) {
        out.push(deriveSolAddress(seed, `m/44'/501'/${i}'`));
      }
      return out;
    }
    case "BIP-44 Solana (Phantom)": {
      // Account-level base m/44'/501'/0'/0' with hardened address leaves.
      const out: DerivedAddress[] = [];
      for (let i = 0; i < depth; i++) {
        out.push(deriveSolAddress(seed, `m/44'/501'/0'/0'/${i}'`));
      }
      return out;
    }
    default: {
      // Unreachable for the table above; a new scheme must be handled here.
      throw new Error(`path-scanner: no derivation implemented for scheme "${scheme.name}"`);
    }
  }
}

/**
 * Scan a seed across ALL standard derivation paths (or the subset matching
 * `coin`). Returns one {@link PathScanGroup} per scheme, in table order.
 *
 * @param seed the BIP-39 seed (mnemonicToSeedSync output)
 * @param opts.coin  "all" | btc | eth | cosmos | sol
 * @param opts.depth address indices per path (default 5); the Ledger Live
 *                   scheme derives depth accounts x depth indices
 */
export function scanDerivationPaths(
  seed: Buffer,
  opts: { coin?: string; depth?: number }
): PathScanGroup[] {
  const depth = opts.depth ?? DEFAULT_DEPTH;
  if (!Number.isInteger(depth) || depth < 1) {
    throw new Error(`path-scanner: depth must be a positive integer, got ${opts.depth}`);
  }
  const filter = opts.coin ?? "all";
  if (filter !== "all" && !(ALL_PATHS.some((p) => p.coin === filter))) {
    throw new Error(
      `path-scanner: unsupported coin "${filter}" — supported: all, ${[...new Set(ALL_PATHS.map((p) => p.coin))].join(", ")}`
    );
  }
  const groups: PathScanGroup[] = [];
  for (const scheme of ALL_PATHS) {
    if (filter !== "all" && scheme.coin !== filter) continue;
    groups.push({
      coin: scheme.coin,
      scheme: scheme.name,
      addresses: deriveScheme(seed, scheme, depth),
    });
  }
  return groups;
}