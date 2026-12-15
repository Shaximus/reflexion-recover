// Keplr wallet plugin.
//
// Implements the shared WalletPlugin contract for Keplr (Cosmos) wallets whose
// encrypted material is stored in the LevelDB record `vault/userPasswordSalt`.
//
//   parse()    -> normalize the vault JSON into KDF parameters
//   verify()   -> fast-path MAC check (PBKDF2 + SHA256), constant-time, no throw
//   decrypt()  -> full AES-CTR chain, recover mnemonic, derive Cosmos address
//
// OFFLINE ONLY. No network calls. Address derivation is from the recovered
// key material / stored compressed pubkey — never a chain query.

import { mnemonicToSeedSync } from "bip39";
import { pubkeyToAddress } from "@cosmjs/amino";
import { EnglishMnemonic, Slip10, Slip10Curve, stringToPath } from "@cosmjs/crypto";
import type {
  DecryptionResult,
  WalletInput,
  WalletParams,
  WalletPlugin,
  WalletType,
  VerifyResult,
} from "../../types/wallet.js";
import { formatPbkdf2Sha256 } from "../../crack/hashcat-bridge.js";
import { decryptKeplr, KEPLR_PBKDF2_ITERATIONS, verifyMac } from "./kdf.js";
import { parseKeplrVault, type KeplrKeyRing, type KeplrVaultParams } from "./vault-parser.js";

/** The default BIP-44 Cosmos (coin type 118) derivation path. */
const COSMOS_PATH = "m/44'/118'/0'/0/0";

/**
 * Read the normalized vault parameters back out of a WalletParams produced by
 * parse(). `WalletParams.params` is typed as `Record<string, unknown>`; the
 * concrete shape is our {@link KeplrVaultParams}.
 */
function readVault(params: WalletParams): KeplrVaultParams {
  return params.params as unknown as KeplrVaultParams;
}

/** Validate a mnemonic string using @cosmjs/crypto's EnglishMnemonic. */
function isValidMnemonic(mnemonic: string): boolean {
  try {
    new EnglishMnemonic(mnemonic);
    return true;
  } catch {
    return false;
  }
}

/**
 * Derive the Cosmos (coin type 118) address from the stored compressed pubkey.
 * Keplr persists the `m/44'/118'/0'/0/0` public key in the vault's non-sensitive
 * record, so the address is computed fully offline and synchronously.
 * Returns null if the pubkey is absent or cannot be processed.
 */
function deriveCosmosAddress(keyRing: KeplrKeyRing): string | null {
  const cosmosPubKey = keyRing.cosmosPubKey;
  if (!cosmosPubKey) return null;
  try {
    const compressed = Buffer.from(cosmosPubKey, "hex");
    if (compressed.length === 0) return null;
    const base64 = compressed.toString("base64");
    return pubkeyToAddress(
      { type: "tendermint/PubKeySecp256k1", value: base64 },
      "cosmos"
    );
  } catch {
    return null;
  }
}

/**
 * Derive the secp256k1 private key at the Cosmos path from the recovered
 * mnemonic: BIP-39 seed -> SLIP-10 (curve "Bitcoin seed") -> privkey.
 * Uses @cosmjs/crypto (Slip10) as requested. Returns null if not derivable.
 */
function deriveCosmosPrivateKey(mnemonic: string): string | null {
  try {
    const seed = mnemonicToSeedSync(mnemonic, "");
    const derived = Slip10.derivePath(
      Slip10Curve.Secp256k1,
      seed,
      stringToPath(COSMOS_PATH)
    );
    return Buffer.from(derived.privkey).toString("hex");
  } catch {
    return null;
  }
}

export class KeplrPlugin implements WalletPlugin {
  readonly type: WalletType = "keplr";
  readonly displayName = "Keplr (Cosmos wallet)";

  /**
   * Extract verification parameters from a Keplr vault (JSON text, buffer, or
   * a file path). Throws if the input is not a valid Keplr vault.
   */
  parse(input: WalletInput): WalletParams {
    const vault = parseKeplrVault(input);
    return { walletType: "keplr", params: vault as unknown as Record<string, unknown> };
  }

  /**
   * FAST-PATH verification. Computes PBKDF2 + the Keplr MAC and compares it
   * against the stored MAC with constant-time equality. MUST NOT throw on a
   * wrong password — returns { found: false } on any error.
   */
  verify(password: string, params: WalletParams): VerifyResult {
    try {
      const vault = readVault(params);
      return { found: verifyMac(password, vault) };
    } catch {
      return { found: false };
    }
  }

  /**
   * FULL decryption. Runs the AES-CTR chain, recovers the mnemonic, and derives
   * the Cosmos address + private key entirely offline. Only called after
   * verify() succeeds, but defensive against a wrong password.
   */
  decrypt(password: string, params: WalletParams): DecryptionResult {
    const vault = readVault(params);
    const { mnemonic } = decryptKeplr(password, vault);
    const keyRing = vault.keyRings[0];

    const addresses: { chain: string; address: string }[] = [];
    const privateKeys: string[] = [];

    const mnemonicOk = mnemonic !== null && isValidMnemonic(mnemonic);
    if (keyRing && mnemonicOk) {
      const cosmosAddress = deriveCosmosAddress(keyRing);
      if (cosmosAddress) {
        addresses.push({ chain: "cosmos", address: cosmosAddress });
      }
      const privKey = deriveCosmosPrivateKey(mnemonic);
      if (privKey) {
        privateKeys.push(privKey);
      }
    }

    // `raw` carries non-sensitive structural fields only; the mnemonic stays in
    // the dedicated field and is never written to logs.
    const raw = keyRing ? { ...keyRing.insensitive } : {};

    return {
      password,
      walletType: "keplr",
      mnemonic,
      privateKeys,
      xprv: null,
      addresses,
      raw,
    };
  }

  /**
   * GPU offload via hashcat mode 10900 (PBKDF2-HMAC-SHA256). The verification
   * vector is the stored userPasswordMac.
   */
  hashcatLine(params: WalletParams): { mode: number; line: string } | null {
    const vault = readVault(params);
    // Keplr uses PBKDF2-HMAC-SHA256, 4000 iterations.
    // The verification vector is the userPasswordMac.
    return {
      mode: 10900,
      line: formatPbkdf2Sha256(
        KEPLR_PBKDF2_ITERATIONS,
        vault.userPasswordSalt,
        vault.userPasswordMac
      ),
    };
  }
}
