// Wallet decryption chain (guide §5.7 — full decryption step).
//
// Runs the plugin's full decryption and returns a {@link DecryptionResult}.
// The plugin performs the primary zeroing of its own intermediate key
// material (see e.g. the Keplr KDF `finally`). This wrapper adds a safety net:
// any Buffer-typed intermediate that a plugin leaves in the result's structural
// payload (`raw`) is zeroed in a `finally`, so sensitive material never lingers
// in memory past the caller's use.
//
// OFFLINE ONLY. No network access. The decrypted result is NOT trusted on its
// own — it must pass {@link verify} (independent re-derivation) before use.
// Mnemonics / private keys are never written to logs.

import type {
  DecryptionResult,
  WalletParams,
  WalletPlugin,
} from "../types/wallet.js";

/**
 * Recursively zero any Buffer-typed values found inside a value tree.
 * Strings (mnemonic, addresses, private keys) are preserved; only `Buffer`
 * instances — the true in-memory intermediates — are wiped in place.
 */
function zeroBuffersIn(value: unknown): void {
  if (!value || typeof value !== "object") return;

  if (Buffer.isBuffer(value)) {
    value.fill(0);
    return;
  }

  if (Array.isArray(value)) {
    for (const item of value) zeroBuffersIn(item);
    return;
  }

  for (const key of Object.keys(value as Record<string, unknown>)) {
    zeroBuffersIn((value as Record<string, unknown>)[key]);
  }
}

/**
 * Run the full decryption chain via the plugin and return the result.
 *
 * @param password the candidate password (only used after verification)
 * @param params   the parsed {@link WalletParams} (from `plugin.parse`)
 * @param plugin   the wallet plugin implementing the {@link WalletPlugin} contract
 * @returns the {@link DecryptionResult}; on a wrong password a plugin may return
 *          a result with `mnemonic: null` (defensive — callers gate on `verify`).
 */
export async function decryptWallet(
  password: string,
  params: WalletParams,
  plugin: WalletPlugin
): Promise<DecryptionResult> {
  let result: DecryptionResult | undefined;

  try {
    // `plugin.decrypt` is synchronous in the type contract, but awaiting a
    // non-promise value is a no-op — this keeps the API uniform for plugins
    // whose decryption may become async in the future.
    result = await plugin.decrypt(password, params);
    return result;
  } finally {
    // Safety net: wipe any Buffer-typed intermediates a plugin stashed into the
    // result's non-sensitive structural payload. The mnemonic / private keys /
    // addresses live in dedicated string fields and are intentionally preserved.
    if (result) {
      zeroBuffersIn(result.raw);
    }
  }
}
