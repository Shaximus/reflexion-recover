// Eternl (Cardano) wallet plugin.
//
// Eternl — the largest Cardano browser wallet — protects its root key with
// PBKDF2-HMAC-SHA512 (210012 iterations) + ChaCha20-Poly1305 (hashcat mode
// 37700). This plugin cracks the password and decrypts the ROOT KEY material;
// CIP-1852 address regeneration (ed25519-BIP32) is a documented TODO —
// emitting the root key alone unblocks import into cardano-cli/Eternl.
//
//   parse()   -> normalize the vault JSON (salt/nonce/tag/encrypted)
//   verify()  -> PBKDF2-SHA512 + ChaCha20-Poly1305 tag oracle, no throw
//   decrypt() -> root-key bytes; JSON plaintext is parsed into `raw`, raw
//                bytes are surfaced hex (terminal-only)
//
// OFFLINE ONLY. No network calls, no chain queries.

import type {
  DecryptionResult,
  VerifyResult,
  WalletInput,
  WalletParams,
  WalletPlugin,
} from "../../types/wallet.js";
import {
  parseEternlVault,
  eternlHashcatLine,
  type EternlVaultParams,
} from "./vault-parser.js";
import { verify, tryDecrypt } from "./kdf.js";

function readVault(params: WalletParams): EternlVaultParams {
  return params.params as unknown as EternlVaultParams;
}

export class EternlPlugin implements WalletPlugin {
  readonly type = "eternl" as const;
  readonly displayName = "Eternl (Cardano wallet)";

  parse(input: WalletInput): WalletParams {
    const vault = parseEternlVault(input);
    return { walletType: "eternl", params: vault as unknown as Record<string, unknown> };
  }

  /**
   * FAST-PATH verification: Poly1305 tag on the root-key blob. Never throws.
   */
  verify(password: string, params: WalletParams): VerifyResult {
    try {
      return { found: verify(password, readVault(params)) };
    } catch {
      return { found: false };
    }
  }

  /**
   * FULL decryption: recover the root-key bytes. TODO(eternl-cip1852): derive
   * CIP-1852 addresses from the root key once an ed25519-BIP32 implementation
   * is available (out of scope per the task brief).
   */
  decrypt(password: string, params: WalletParams): DecryptionResult {
    const vault = readVault(params);
    const plaintext = tryDecrypt(password, vault);

    const raw: Record<string, unknown> = {
      kdf: "pbkdf2-hmac-sha512",
      iterations: vault.iterations,
      cipher: "chacha20-poly1305",
    };

    if (plaintext === null) {
      return {
        password,
        walletType: "eternl",
        mnemonic: null,
        privateKeys: [],
        xprv: null,
        addresses: [],
        raw: { ...raw, found: false, reason: "Poly1305 tag mismatch" },
      };
    }

    // If the root-key blob happens to be JSON (some exports wrap it), expose
    // the STRUCTURE only; the bytes themselves stay in privateKeys (terminal).
    const text = plaintext.toString("utf8");
    if (/^[\x20-\x7e\r\n]+$/.test(text)) {
      try {
        raw.rootKeyJson = JSON.parse(text);
      } catch {
        // Not JSON — keep the hex path below.
      }
    }

    return {
      password,
      walletType: "eternl",
      mnemonic: null,
      privateKeys: [plaintext.toString("hex")],
      xprv: null,
      addresses: [],
      raw: { ...raw, found: true, rootKeyBytes: plaintext.length },
    };
  }

  /**
   * GPU fast-path: hashcat mode 37700. Line layout pinned from
   * module_37700.c ST_HASH + tools/test_modules/m37700.py:
   *   ETERNL:<salt 64hex><nonce 24hex><tag 32hex><ct 330hex>
   * (one contiguous hex body after the signature colon).
   */
  hashcatLine(params: WalletParams): { mode: number; line: string } | null {
    try {
      return { mode: 37700, line: eternlHashcatLine(readVault(params)) };
    } catch {
      return null;
    }
  }
}