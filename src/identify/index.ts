// The identify module's public surface.
//
// `detectWallet` classifies an input into a WalletType; `getPlugin` resolves
// that type to its implementation. These two are the only entry points the
// core pipeline needs.

export { detectWallet, type WalletDetectionResult } from "./detector.js";
export { getPlugin } from "./registry.js";
