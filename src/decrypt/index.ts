// Recovery confirmation — the false-positive gate (guide §5.7).
//
// `confirmRecovery` ties the decryption chain and the independent secondary
// verifier together. A result is reported `confirmed: true` ONLY when it passes
// the independent re-derivation (verify). A wrong password that produces a
// "valid-looking" mnemonic is rejected here — that is the whole point of the
// secondary verifier: no crack result is ever reported as a recovery without
// passing independent verification.
//
// OFFLINE ONLY. Everything is local crypto; the expected address is
// client-provided and never fetched from a blockchain API.

export { decryptWallet } from "./decryptor.js";
export {
  verify,
  deriveAddressForMnemonic,
  canIndependentlyVerify,
  type VerificationResult,
} from "./verifier.js";

import type {
  DecryptionResult,
  WalletParams,
  WalletPlugin,
} from "../types/wallet.js";
import { decryptWallet } from "./decryptor.js";
import { verify, type VerificationResult } from "./verifier.js";

/** The output of {@link confirmRecovery}. */
export interface ConfirmRecoveryResult {
  /** True iff the decrypted result passed independent re-derivation. */
  confirmed: boolean;
  /** The decryption result (may carry `mnemonic: null` on a wrong password). */
  result: DecryptionResult;
  /** The independent secondary-verification outcome (guide §5.7). */
  verification: VerificationResult;
}

/**
 * Confirm a recovery by running the full decryption chain and then the
 * independent secondary verification against a client-provided address.
 *
 * @param password      candidate password
 * @param params        parsed {@link WalletParams}
 * @param plugin        the wallet plugin
 * @param expectedAddress a CLIENT-PROVIDED address to confirm against
 *                      (offline — never a network lookup)
 * @returns `{ confirmed, result, verification }`; `confirmed` is true ONLY when
 *          the recovered mnemonic independently re-derives `expectedAddress`.
 */
export async function confirmRecovery(
  password: string,
  params: WalletParams,
  plugin: WalletPlugin,
  expectedAddress: string
): Promise<ConfirmRecoveryResult> {
  const result = await decryptWallet(password, params, plugin);
  const verification = verify(result, expectedAddress);
  return { confirmed: verification.verified, result, verification };
}
