// Aegis Authenticator vault plugin.
//
// Aegis stores TOTP/HOTP (and Steam/MOTP/Yandex) secrets in a JSON vault that
// can be encrypted with a password (scrypt + AES-256-GCM, LUKS-style key
// slots). This plugin recovers the vault password via the GCM-tag oracle and,
// on success, extracts the OTP entries.
//
// Result mapping (an Aegis vault holds no mnemonic / chain addresses):
//   - DecryptionResult.mnemonic    -> null
//   - DecryptionResult.privateKeys -> the Base32 OTP secrets (SENSITIVE —
//                                     reported terminal-only via
//                                     logger.reportSecret, guide §8.4)
//   - DecryptionResult.raw.entries -> entry metadata (issuer/name/type/digits/…)
//                                     with the secrets STRIPPED
//
// OFFLINE ONLY. No network, no chain queries (there is no chain).

import type {
  DecryptionResult,
  VerifyResult,
  WalletInput,
  WalletParams,
  WalletPlugin,
} from "../../types/wallet.js";
import { parseAegisVault, type AegisCryptoParams } from "./vault-parser.js";
import { unlockMasterKey, decryptDb, verify as verifyKdf } from "./kdf.js";

export class AegisPlugin implements WalletPlugin {
  readonly type = "aegis" as const;
  readonly displayName = "Aegis Authenticator";

  parse(input: WalletInput): WalletParams {
    const params = parseAegisVault(input);
    return { walletType: "aegis", params: params as unknown as Record<string, unknown> };
  }

  verify(password: string, params: WalletParams): VerifyResult {
    // The GCM auth tag on the wrapped master key is the oracle. A wrong
    // password fails the tag -> { found: false }; this NEVER throws.
    try {
      return { found: verifyKdf(password, params.params as unknown as AegisCryptoParams) };
    } catch {
      return { found: false };
    }
  }

  decrypt(password: string, params: WalletParams): DecryptionResult {
    const p = params.params as unknown as AegisCryptoParams;
    const masterKey = unlockMasterKey(password, p);
    if (masterKey === null) return emptyResult(password, p, "no password slot unlocked");

    try {
      const dbPlain = decryptDb(masterKey, p);
      if (dbPlain === null) return emptyResult(password, p, "db GCM tag mismatch");

      let db: unknown;
      try {
        db = JSON.parse(dbPlain.toString("utf8"));
      } catch {
        return emptyResult(password, p, "decrypted db is not valid JSON");
      }
      return buildResult(password, p, db);
    } finally {
      masterKey.fill(0);
    }
  }
}

function emptyResult(password: string, p: AegisCryptoParams, reason: string): DecryptionResult {
  return {
    password,
    walletType: "aegis",
    mnemonic: null,
    privateKeys: [],
    xprv: null,
    addresses: [],
    raw: { found: false, reason, slots: p.slots.length, biometricSlots: p.biometricSlots },
  };
}

/** Entry metadata that is safe to carry in `raw` — the secret is stripped. */
interface OtpEntryMeta {
  type: string;
  uuid: string;
  name: string;
  issuer: string;
  note: string;
  favorite: boolean;
  /** algo/digits/period/counter — NEVER the secret. */
  info: Record<string, unknown>;
}

function buildResult(password: string, p: AegisCryptoParams, db: unknown): DecryptionResult {
  const obj = (db !== null && typeof db === "object" ? db : {}) as Record<string, unknown>;
  const rawEntries = Array.isArray(obj.entries) ? obj.entries : [];
  const secrets: string[] = [];
  const entries: OtpEntryMeta[] = [];

  for (const rawEntry of rawEntries) {
    if (rawEntry === null || typeof rawEntry !== "object") continue;
    const e = rawEntry as Record<string, unknown>;
    const info = (e.info !== null && typeof e.info === "object" ? e.info : {}) as Record<
      string,
      unknown
    >;
    if (typeof info.secret === "string" && info.secret.length > 0) {
      secrets.push(info.secret);
    }
    // Copy every info field EXCEPT the secret into the metadata view.
    const infoRest: Record<string, unknown> = {};
    for (const [k, v] of Object.entries(info)) {
      if (k !== "secret") infoRest[k] = v;
    }
    entries.push({
      type: typeof e.type === "string" ? e.type : "unknown",
      uuid: typeof e.uuid === "string" ? e.uuid : "unknown",
      name: typeof e.name === "string" ? e.name : "",
      issuer: typeof e.issuer === "string" ? e.issuer : "",
      note: typeof e.note === "string" ? e.note : "",
      favorite: e.favorite === true,
      info: infoRest,
    });
  }

  return {
    password,
    walletType: "aegis",
    mnemonic: null,
    privateKeys: secrets, // Base32 TOTP/HOTP secrets — terminal-only reporting.
    xprv: null,
    addresses: [],
    raw: {
      found: true,
      dbVersion: typeof obj.version === "number" ? obj.version : null,
      entryCount: entries.length,
      entries,
      groups: Array.isArray(obj.groups) ? obj.groups : [],
      slots: p.slots.length,
      biometricSlots: p.biometricSlots,
    },
  };
}
