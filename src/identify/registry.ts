// The plugin registry — the SINGLE place that maps a WalletType to its plugin.
//
// The core pipeline (cracker / decryptor / verifier) depends only on this
// `getPlugin` lookup. To add a new wallet type you register a plugin here and
// implement the shared `WalletPlugin` contract — the pipeline itself never
// changes. Unregistered types throw a clear, actionable error.

import type { WalletPlugin, WalletType } from "../types/wallet.js";
import { KeplrPlugin } from "../plugins/keplr/plugin.js";
import { BitcoinCorePlugin } from "../plugins/bitcoin-core/plugin.js";
import { ElectrumPlugin } from "../plugins/electrum/plugin.js";
import { MetamaskPlugin } from "../plugins/metamask/plugin.js";
import { Bip38Plugin } from "../plugins/bip38/plugin.js";
import { AegisPlugin } from "../plugins/aegis/plugin.js";
import { CosmostationPlugin } from "../plugins/cosmostation/plugin.js";
import { ExodusPlugin } from "../plugins/exodus/plugin.js";
import { EternlPlugin } from "../plugins/eternl/plugin.js";

/**
 * Type → plugin instances. Extend this map (never the pipeline) to support more
 * wallet formats. Each entry is a fresh instance of a `WalletPlugin`.
 */
const registry = new Map<WalletType, WalletPlugin>();

// Keplr, Bitcoin Core, Electrum, MetaMask, BIP-38, Aegis, Cosmostation,
// Exodus, and Eternl are implemented.
registry.set("keplr", new KeplrPlugin());
registry.set("bitcoin-core", new BitcoinCorePlugin());
registry.set("electrum", new ElectrumPlugin());
registry.set("metamask", new MetamaskPlugin());
registry.set("bip38", new Bip38Plugin());
registry.set("aegis", new AegisPlugin());
registry.set("cosmostation", new CosmostationPlugin());
registry.set("exodus", new ExodusPlugin());
registry.set("eternl", new EternlPlugin());
// Leap Wallet is a Keplr fork: a Leap vault is Keplr-shaped, so the detector
// classifies it as "keplr" and the Keplr decryptor already accepts it. This
// alias lets callers request the same decryptor explicitly under the Leap
// name (task-h H4 decision — near-zero code, per the R1 ruling).
registry.set("leap", new KeplrPlugin());

/**
 * Resolve the {@link WalletPlugin} for a wallet type.
 *
 * @throws a clear Error when the type has no registered plugin (so a caller
 *        that received a detection result for an unimplemented format fails
 *        loudly rather than silently proceeding).
 */
export function getPlugin(type: WalletType): WalletPlugin {
  const plugin = registry.get(type);
  if (!plugin) {
    throw new Error(
      `No plugin registered for wallet type "${type}". ` +
        `Register it in src/identify/registry.ts (the pipeline must not change).`
    );
  }
  return plugin;
}
