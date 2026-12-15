// Metamask wallet plugin (guide §6.4).
//
// Implements the shared WalletPlugin contract for MetaMask (browser) wallets
// whose encrypted vault is stored in the LevelDB record `KeyringController`.
//
//   parse()    -> normalize the vault (crypto{} / data{} shape) into KDF params
//   verify()   -> FAST-PATH: PBKDF2-HMAC-SHA256 + AES-256-GCM tag check
//   decrypt()  -> GCM-decrypt -> JSON keyring -> mnemonic -> BIP-44 eth address
//
// The GCM auth tag is the verification signal (there is NO separate SHA MAC):
// a wrong password yields a wrong key, so `decipher.final()` throws and the
// verification reports found:false WITHOUT throwing. This is fundamentally
// different from Keplr's SHA-MAC + AES-CTR chain — the Keplr MAC logic is NOT
// ported here.
//
// OFFLINE ONLY. No network calls. Address derivation is BIP-44
// `m/44'/60'/0'/0/0` on secp256k1 from the recovered mnemonic, never a chain
// query. (ethers v6 quirk: `HDNodeWallet.fromMnemonic(string)` and
// `getSeedFromMnemonic` are unavailable, so we derive via
// `HDNodeWallet.fromSeed(mnemonicToSeedSync(mnemonic, ""))` — see the README.)

import { mnemonicToSeedSync } from "bip39";
import { HDNodeWallet } from "ethers";
import type {
  DecryptionResult,
  WalletInput,
  WalletParams,
  WalletPlugin,
  WalletType,
  VerifyResult,
} from "../../types/wallet.js";
import { formatEthereumPbkdf2 } from "../../crack/hashcat-bridge.js";
import { decrypt as gcmDecrypt, verify as gcmVerify } from "./kdf.js";
import { parseMetaMaskVault, type MetaMaskCryptoParams } from "./vault-parser.js";

/** The BIP-44 Ethereum (coin type 60) derivation path. */
const ETH_PATH = "m/44'/60'/0'/0/0";

/** Read the normalized vault params back out of a WalletParams from parse(). */
function readVault(params: WalletParams): MetaMaskCryptoParams {
  return params.params as unknown as MetaMaskCryptoParams;
}

/** True for a non-null, non-array plain object. */
function isPlainObject(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

/**
 * Extract BIP-39 mnemonics from a decrypted MetaMask keyring payload. The
 * plaintext is a JSON array of keyring entries, e.g.
 * `[{"type":"HD Key Tree","data":{"mnemonic":"..."}}]`; some entries (Hardware,
 * Token, etc.) have no mnemonic. We collect every mnemonic we find.
 */
function extractMnemonics(parsed: unknown): string[] {
  const out: string[] = [];
  const visit = (value: unknown): void => {
    if (Array.isArray(value)) {
      for (const item of value) visit(item);
      return;
    }
    if (isPlainObject(value)) {
      // obsidian keyring: { type, data: { mnemonic } }
      if (isPlainObject(value.data) && typeof value.data.mnemonic === "string") {
        out.push(value.data.mnemonic as string);
      } else if (typeof value.mnemonic === "string") {
        out.push(value.mnemonic as string);
      }
      // Do not recurse into `data` again (avoid double-collecting).
      for (const key of Object.keys(value)) {
        if (key === "data") continue;
        visit(value[key]);
      }
    }
  };
  visit(parsed);
  return out;
}

/**
 * Derive the Ethereum address at `m/44'/60'/0'/0/0` from a mnemonic, fully
 * offline. ethers v6 removed `HDNodeWallet.fromMnemonic(string)` and
 * `getSeedFromMnemonic`, so we go via the BIP-39 seed:
 * `HDNodeWallet.fromSeed(mnemonicToSeedSync(mnemonic, "")).derivePath(...)`.
 * Returns null (and yields no address) on any failure.
 */
function deriveEthAddress(mnemonic: string): { address: string; privateKey: string } | null {
  try {
    const seed = mnemonicToSeedSync(mnemonic, "");
    const wallet = HDNodeWallet.fromSeed(seed).derivePath(ETH_PATH);
    return { address: wallet.address, privateKey: wallet.privateKey };
  } catch {
    return null;
  }
}

/** Validate a mnemonic string using bip39 (12/24 word checksums). */
function isValidMnemonic(mnemonic: string): boolean {
  try {
    return mnemonicToSeedSync(mnemonic, "").length === 64;
  } catch {
    return false;
  }
}

export class MetamaskPlugin implements WalletPlugin {
  readonly type: WalletType = "metamask";
  readonly displayName = "MetaMask (browser wallet)";

  /**
   * Extract verification parameters from a Metamask vault (raw JSON text /
   * buffer / file). Throws if the input is not a valid Metamask vault. A
   * Chrome LevelDB directory must be read via readVaultFromLevelDb() first
   * (parse() is synchronous); see the README.
   */
  parse(input: WalletInput): WalletParams {
    const vault = parseMetaMaskVault(input);
    return { walletType: "metamask", params: vault as unknown as Record<string, unknown> };
  }

  /**
   * FAST-PATH verification. Recomputes the derived key and attempts the
   * AES-256-GCM decrypt; the auth tag validating is the confirmation.
   * MUST NOT throw on a wrong password — returns { found: false } on any error.
   */
  verify(password: string, params: WalletParams): VerifyResult {
    try {
      const vault = readVault(params);
      return { found: gcmVerify(password, vault) };
    } catch {
      return { found: false };
    }
  }

  /**
   * FULL decryption. GCM-decrypts to the keyring JSON, recovers the mnemonic,
   * and derives the Ethereum address entirely offline. Defensive against a
   * wrong password: a failed GCM decrypt yields empty plaintext -> no
   * recovered material (never a throw).
   */
  decrypt(password: string, params: WalletParams): DecryptionResult {
    const vault = readVault(params);
    const plaintext = gcmDecrypt(password, vault);

    // Empty plaintext (wrong password / GCM auth failure) -> no material.
    if (plaintext.length === 0) {
      return {
        password,
        walletType: "metamask",
        mnemonic: null,
        privateKeys: [],
        xprv: null,
        addresses: [],
        raw: { shape: vault.shape, cipher: vault.cipherName, found: false },
      };
    }

    let parsed: unknown;
    try {
      parsed = JSON.parse(plaintext.toString("utf8"));
    } catch {
      // Wrong password -> garbage plaintext that is not valid JSON.
      return {
        password,
        walletType: "metamask",
        mnemonic: null,
        privateKeys: [],
        xprv: null,
        addresses: [],
        raw: { shape: vault.shape, cipher: vault.cipherName, found: false },
      };
    }

    const mnemonics = extractMnemonics(parsed);
    const mnemonic = mnemonics.length > 0 ? mnemonics[0]! : null;

    const addresses: { chain: string; address: string }[] = [];
    const privateKeys: string[] = [];
    if (mnemonic && isValidMnemonic(mnemonic)) {
      const derived = deriveEthAddress(mnemonic);
      if (derived) {
        addresses.push({ chain: "eth", address: derived.address });
        privateKeys.push(derived.privateKey);
      }
    }

    return {
      password,
      walletType: "metamask",
      mnemonic,
      privateKeys,
      xprv: null,
      addresses,
      raw: {
        shape: vault.shape,
        cipher: vault.cipherName,
        kdf: vault.kdf,
        iterations: vault.iterations,
        version: vault.version,
        found: mnemonic !== null,
      },
    };
  }

  /**
   * GPU offload via hashcat mode 15600 (ETH-PBKDF2). The GCM auth tag (mac)
   * is the verification vector.
   */
  hashcatLine(params: WalletParams): { mode: number; line: string } | null {
    const vault = readVault(params);
    return {
      mode: 15600,
      line: formatEthereumPbkdf2(vault.iterations, vault.salt, vault.cipher, vault.mac),
    };
  }
}
