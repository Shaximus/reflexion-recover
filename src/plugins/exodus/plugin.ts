// Exodus desktop wallet plugin.
//
// Exodus (Windows/macOS/Linux desktop multi-coin wallet) stores the encrypted
// seed in `exodus.wallet/seed.seco` (SECO v0 container: scrypt + AES-256-GCM,
// hashcat mode 28200). When no custom password is set, the decryption phrase
// sits in the sibling `passphrase.json` ({"passphrase": ...}) — the plugin
// picks it up automatically and reports it as the no-crack path.
//
//   parse()   -> parse seed.seco (path / directory / bytes) + passphrase.json
//   verify()  -> scrypt -> AES-256-GCM blob-key unwrap tag check, no throw
//   decrypt() -> full chain; best-effort seed-payload unwrap (gzip / length
//                prefix / raw). Exodus' proprietary binary seed encoding is
//                reported as hex; mapping it to BIP-39 words needs the
//                bitcoin-seed serializer — documented TODO below.
//
// OFFLINE ONLY. No network calls.

import type {
  DecryptionResult,
  VerifyResult,
  WalletInput,
  WalletParams,
  WalletPlugin,
} from "../../types/wallet.js";
import { parseExodusSeco, type ExodusSecoParams } from "./vault-parser.js";
import { verify, decryptSeed, decodeSeedPayload } from "./kdf.js";

function readParams(params: WalletParams): ExodusSecoParams {
  return params.params as unknown as ExodusSecoParams;
}

/** BIP-39 word counts — a crude "this plaintext is a mnemonic" sanity gate. */
const WORD_COUNTS = new Set([12, 15, 18, 21, 24]);

export class ExodusPlugin implements WalletPlugin {
  readonly type = "exodus" as const;
  readonly displayName = "Exodus (desktop seed.seco)";

  /**
   * Parse a SECO file or an exodus.wallet directory. Throws when the input
   * is not a valid SECO container.
   */
  parse(input: WalletInput): WalletParams {
    const params = parseExodusSeco(input);
    return { walletType: "exodus", params: params as unknown as Record<string, unknown> };
  }

  /**
   * FAST-PATH verification: scrypt + AES-256-GCM tag on the blob-key unwrap.
   * Never throws on a wrong password.
   */
  verify(password: string, params: WalletParams): VerifyResult {
    try {
      return { found: verify(password, readParams(params)) };
    } catch {
      return { found: false };
    }
  }

  /**
   * FULL decryption: unwrap the blob key, decrypt the seed blob, then
   * best-effort strip Exodus' container layers (gzip / length prefix).
   *
   * NO-PASSWORD PATH: when the wallet has no custom password, the phrase sits
   * in the sibling passphrase.json. If the given password fails to unwrap but
   * a stored passphrase exists, the seed is recovered with the STORED phrase
   * ("report the seed without cracking"). verify() stays candidate-pure, so
   * the cracker's found/false semantics are unaffected.
   *
   * The inner bytes are Exodus' proprietary seed encoding (a bitcoin-seed
   * binary blob). TODO(exodus-seed-decode): implement the bitcoin-seed
   * serializer to recover BIP-39 words from it; until then the payload is
   * surfaced as hex (terminal-only) plus a word-count check for the rare
   * plaintext-text case.
   */
  decrypt(password: string, params: WalletParams): DecryptionResult {
    const p = readParams(params);
    let plaintext = decryptSeed(password, p);
    let passwordUsed = password;
    if (plaintext === null && p.storedPassphrase !== null) {
      const viaStored = decryptSeed(p.storedPassphrase, p);
      if (viaStored !== null) {
        plaintext = viaStored;
        passwordUsed = p.storedPassphrase;
      }
    }

    // Non-sensitive structural summary (checksum-verified fields only).
    const raw: Record<string, unknown> = {
      scrypt: { N: p.n, r: p.r, p: p.p },
      cipher: "aes-256-gcm",
      hasStoredPassphrase: p.storedPassphrase !== null,
    };

    if (plaintext === null) {
      return {
        password,
        walletType: "exodus",
        mnemonic: null,
        privateKeys: [],
        xprv: null,
        addresses: [],
        raw: { ...raw, found: false, reason: "blob GCM tag mismatch" },
      };
    }

    const { bytes, layer } = decodeSeedPayload(plaintext);
    const text = bytes.toString("utf8");
    const words = text.trim().split(/\s+/);
    // Only treat as a mnemonic when it is clean printable text of a BIP-39 word count.
    const looksLikeMnemonic =
      /^[\x20-\x7e]+$/.test(text.trim()) && WORD_COUNTS.has(words.length) && bytes.length < 512;

    return {
      password: passwordUsed,
      walletType: "exodus",
      mnemonic: looksLikeMnemonic ? text.trim() : null,
      // The decrypted seed payload (hex) is the spend-relevant secret — terminal-only.
      privateKeys: [bytes.toString("hex")],
      xprv: null,
      addresses: [],
      raw: { ...raw, found: true, payloadLayer: layer, payloadBytes: bytes.length },
    };
  }

  /**
   * GPU fast-path: hashcat mode 28200 ("Exodus Desktop Wallet (scrypt)").
   *
   * Line layout pinned from hashcat tools/exodus2hashcat.py (the canonical
   * extractor) and module_28200.c's ST_HASH:
   *   EXODUS:<N>:<r>:<p>:<b64 salt 32B>:<b64 blobKeyIv 12B>:<b64 blobKeyCt 32B>:<b64 blobKeyTag 16B>
   * (standard base64 with padding, exactly as b64encode() emits in the tool).
   */
  hashcatLine(params: WalletParams): { mode: number; line: string } | null {
    try {
      const p = readParams(params);
      const line = [
        "EXODUS",
        String(p.n),
        String(p.r),
        String(p.p),
        p.salt.toString("base64"),
        p.blobKeyIv.toString("base64"),
        p.blobKeyCiphertext.toString("base64"),
        p.blobKeyTag.toString("base64"),
      ].join(":");
      return { mode: 28200, line };
    } catch {
      return null;
    }
  }
}