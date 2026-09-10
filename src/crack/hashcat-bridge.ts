// hashcat bridge — OFFLOAD for the expensive (scrypt-heavy) wallet formats.
//
// OFFLINE ONLY: when implemented, this spawns a LOCAL `hashcat` binary via
// child_process. It never makes any network call.
//
// BIP-38 wallets use scrypt (N=16384, r=8, p=8) — tens of milliseconds per
// candidate on CPU. Offloading that to a local hashcat instance (which can use
// the GPU) is where the speed comes from. This is a STUB for the first
// version: the interface is fixed so the engine can call it once a local
// hashcat binary is wired up.

/** hashcat attack modes the bridge is expected to support (guide §). */
export const HASHCAT_MODES = {
  /** BIP-38 unencrypted / encrypted scrypt wallet. */
  bip38: 13100,
  /** Bitcoin Core wallet.dat (mkey, PBKDF2-SHA1). */
  bitcoinCore: 11300,
} as const;

/**
 * Offload a batch of candidate passwords to a local hashcat instance.
 *
 * @param mode         hashcat `-m` mode (e.g. 13100 for BIP-38 scrypt).
 * @param salt         the wallet salt bytes (from the parsed WalletParams).
 * @param passwordFile path to a wordlist file of candidate passwords.
 * @returns            the matching password, or null if none in the file matched.
 *
 * @throws "not yet implemented" — this is a stub. The signature is final and
 *         must not change when the real implementation lands.
 */
export async function runHashcat(
  mode: number,
  salt: Buffer,
  passwordFile: string
): Promise<string | null> {
  // The real implementation will spawn `hashcat -m <mode> -a 0 <file> <hash>`
  // locally, parse its output, and return the matching password (or null).
  // Referencing all three params keeps the documented signature stable.
  throw new Error(
    `runHashcat: not yet implemented (mode=${mode}, salt=${salt.length}B, file="${passwordFile}")`
  );
}

/**
 * Whether the scrypt-heavy offload path is available. Always false for the
 * first version; the engine falls back to CPU verification.
 */
export function isHashcatAvailable(): boolean {
  return false;
}
