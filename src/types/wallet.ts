// Core type contracts for reflexion-recover.
// These interfaces are the shared contract every module and plugin builds against.
// Do not import runtime dependencies here — types only.

/**
 * The set of wallet formats the toolkit understands.
 * Add a new wallet type by registering a plugin — the core pipeline must NOT change.
 */
export type WalletType =
  | "keplr"
  | "bitcoin-core"
  | "electrum"
  | "metamask"
  | "bip38"
  | "aegis"
  | "cosmostation"
  | "exodus"
  | "eternl"
  /**
   * Leap Wallet — a Keplr fork. A Leap vault is Keplr-shaped, so detection
   * classifies it as "keplr"; this alias exists so callers can request the
   * Keplr decryptor explicitly under the Leap name (see registry.ts).
   */
  | "leap"
  | "unknown";

/**
 * Parameters a plugin extracts from a wallet file and needs to verify/decrypt.
 * Shape is plugin-specific; the cracker and decryptor consume only what each plugin exposes.
 */
export interface WalletParams {
  walletType: WalletType;
  /**
   * Raw, plugin-specific verification parameters (salt, MAC, KDF config, ciphertext, ...).
   * Each plugin documents the exact fields in its README.
   */
  params: Record<string, unknown>;
}

/** Result of a fast-path verification: does this password produce the right MAC/hash? */
export interface VerifyResult {
  found: boolean;
}

/** Result of a full decryption. Sensitive material is held in Buffers, zeroed after use. */
export interface DecryptionResult {
  password: string;
  walletType: WalletType;
  /** BIP-39 mnemonic, if the wallet stores one. */
  mnemonic: string | null;
  /** Private keys / ckeys / OTP seeds (Aegis), if extractable. Terminal-only reporting. */
  privateKeys: string[];
  /** Extended private key, if applicable (Bitcoin Core, Electrum). */
  xprv: string | null;
  /** Derived addresses for the wallet type (for verification, not network queries). */
  addresses: { chain: string; address: string }[];
  /** Full decrypted vault data (non-sensitive structural fields). */
  raw: Record<string, unknown>;
}

/**
 * A single wallet format. Implementing this interface is the ONLY way to add a new wallet type.
 * Every method is pure-crypto / offline. No network calls in any implementation.
 */
export interface WalletPlugin {
  /** Stable identifier matching the WalletType. */
  readonly type: WalletType;
  /** Human-readable name for progress/logs. */
  readonly displayName: string;

  /**
   * Extract verification parameters from a wallet file (or file buffer).
   * May throw if the file is not this wallet type.
   * @param data raw file bytes OR a directory path (LevelDB) — plugin decides.
   */
  parse(input: WalletInput): WalletParams;

  /**
   * FAST-PATH verification. Computes the KDF + MAC and checks it against the
   * stored MAC WITHOUT full decryption. This is what the cracker calls millions of times.
   * MUST be deterministic: correct password -> found:true, wrong password -> found:false.
   * MUST NOT throw on a wrong password — return { found: false }.
   * @param password candidate password
   * @param params   parameters from parse()
   */
  verify(password: string, params: WalletParams): VerifyResult;

  /**
   * FULL decryption. Only called once verification succeeds. Returns sensitive material.
   * @param password correct password
   * @param params   parameters from parse()
   */
  decrypt(password: string, params: WalletParams): DecryptionResult;

  /**
   * Extract a hashcat-formatted hash line from the wallet parameters.
   * Returns null if this wallet type has no hashcat mode or the params
   * are insufficient for GPU offload.
   */
  hashcatLine?(params: WalletParams): { mode: number; line: string } | null;
}

/** Input to parse(): either raw bytes (file) or a path (for LevelDB dirs / block carving). */
export type WalletInput =
  | { kind: "buffer"; data: Buffer; name?: string }
  | { kind: "path"; path: string }
  | { kind: "text"; text: string; name?: string };

/**
 * The contract the cracker and decryptor depend on. A plugin that implements
 * WalletPlugin satisfies this. Kept explicit so tests can mock it.
 */
export interface CrackablePlugin {
  parse(input: WalletInput): WalletParams;
  verify(password: string, params: WalletParams): VerifyResult;
}
