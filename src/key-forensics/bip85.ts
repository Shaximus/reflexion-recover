// Task G4 — BIP-85 deterministic application entropy from a known parent seed.
//
// The parent seed/mnemonic is known (the user's wallet was created from a
// BIP-85-derived child, Coldcard-style). Re-derive it offline:
//
//   1. BIP-32 path m/83696968'/{app}'/… (83696968 is the registered BIP-85
//      purpose in the shipped spec — NOT the old draft's 85');
//   2. the node's private key k is processed with
//      HMAC-SHA512(key="bip-entropy-from-k", msg=k) -> 64 bytes of entropy;
//   3. each application truncates/encodes the entropy per its spec section.
//
// OFFLINE ONLY: node:crypto HMAC + bip39 + the repo's bip32 root factory
// (src/seed-recover/derive.ts btcRootNode) + dependency-free Base58Check.
//
// Apps implemented (current BIP-85 v2.1.1 app table; the brief's 0/32/33/39/44
// list came from the older draft — the shipped spec renumbered everything):
//   2'      HD-seed WIF — first 32 bytes of entropy as a compressed WIF.
//   32'     XPRV — first 32 bytes = chain code, second 32 = private key,
//           depth/child/fingerprint forced to zero, xprv version bytes.
//   39'     BIP-39 mnemonic — trailing bytes of the HMAC output truncated to
//           the word count (12/15/18/21/24 words = 16/20/24/28/32 bytes kept,
//           leading bytes), then entropyToMnemonic (English, language 0').
//   128169' HEX — leading numBytes (16..64) of the entropy, hex-encoded.
// Out of scope (documented): PWD base64/base85, RSA/DRNG, DICE, Nostr.
//
// FINAL-INDEX HARDENING: every path level INCLUDING the final index is
// hardened. The wiki's example paths render the tail ambiguously, but the
// official test vectors below only reproduce with the fully hardened reading
// (verified against all four app vectors at implementation time); the tests
// pin the vectors, so any spec ambiguity is settled by asserted output.
//
// VECTORS (BIP-85 v2.1.1, https://github.com/bitcoin/bips/blob/master/bip-0085.mediawiki,
// master xprv9s21ZrQH143K2LBWUUQRFXhucrQqBpKdRRxNVq2zBqsx8HVqFk2uYo8kmbaLLHRdqtQpUm98uKfu3vca1LqdGhUtyoFnCNkfmXRyPXLjbKb):
//   m/83696968'/2'/0'            -> WIF Kzyv4uF39d4Jrw2W7UryTHwZr1zQVNk4dAFyqE6BuMrMh1Za7uhp
//   m/83696968'/32'/0'          -> xprv9s21ZrQH143K2srSbCSg4m4kLvPMzcWydgmKEnMmoZUurYuBuYG46c6P71UGXMzmriLzCCBvKQWBUv3vPB3m1SATMhp3uEjXHJ42jFg7myX
//   m/83696968'/39'/0'/12'/0'    -> entropy 6250b68daf746d12a24d58b4787a714b
//                                   mnemonic "girl mad pet galaxy egg matter matrix prison refuse sense ordinary nose"
//   m/83696968'/128169'/64'/0'   -> entropy 492db469…a5c (64 bytes)

import { createHmac } from "node:crypto";

import { entropyToMnemonic, mnemonicToSeedSync, validateMnemonic } from "bip39";
import type { BIP32Interface } from "bip32";
import * as tinySecp from "tiny-secp256k1";

import { btcRootNode } from "../seed-recover/derive.js";
import { base58CheckEncode } from "../utils/base58.js";

/** The registered BIP-85 derivation purpose. */
export const BIP85_PURPOSE = 83696968;

/** The HMAC key the spec mandates for the entropy-hardening step. */
export const BIP85_HMAC_KEY = "bip-entropy-from-k";

/** XPRV version bytes (SLIP-132) — app 32' serializes with these. */
const XPRV_VERSION = Buffer.from("0488ade4", "hex");

/** BIP-39 word counts this module derives for app 39'. */
export const BIP39_WORD_COUNTS = [12, 15, 18, 21, 24] as const;
export type Bip39WordCount = (typeof BIP39_WORD_COUNTS)[number];

/** Apps this module implements, with their spec section labels. */
export const BIP85_APPS = [2, 32, 39, 128169] as const;
export type Bip85App = (typeof BIP85_APPS)[number];

/** One derivation request. */
export interface Bip85Request {
  app: Bip85App;
  /** Final index — hardened, like every level of this derivation (BIP-85 v2.1.1 vectors). */
  index: number;
  /** App 39' only: BIP-39 word count (default 12). */
  words?: Bip39WordCount;
  /** App 128169' only: number of entropy bytes, 16..64 (default 32). */
  hexBytes?: number;
}

/** One derived BIP-85 result. All `secret` fields are terminal-only. */
export interface Bip85Derivation {
  /** The full derivation path, e.g. m/83696968'/39'/0'/12'/0'. */
  path: string;
  app: Bip85App;
  index: number;
  /** App label for reports. */
  label: string;
  /** The full 64-byte HMAC-SHA512 entropy, hex (secret). */
  entropyHex: string;
  /** The app-specific recovered artifact (secret): WIF / xprv / mnemonic / hex. */
  secret: string;
  /** App 39' only: validateMnemonic verdict on the derived mnemonic. */
  mnemonicValid?: boolean;
}

/** HMAC-SHA512(key="bip-entropy-from-k", msg=node.privateKey) — the spec's entropy step. */
export function bip85Entropy(node: BIP32Interface): Buffer {
  if (node.privateKey === undefined) {
    throw new Error("bip85: derived node has no private key (public-only node)");
  }
  return createHmac("sha512", BIP85_HMAC_KEY).update(node.privateKey).digest();
}

/** Root node from a validated BIP-39 mnemonic (no passphrase). */
export function bip85RootFromMnemonic(mnemonic: string): BIP32Interface {
  if (!validateMnemonic(mnemonic)) {
    throw new Error("bip85: input is not a valid BIP-39 mnemonic");
  }
  // Seed derivation is the repo-standard path (bip39 -> BIP-32 root).
  return btcRootNode(mnemonicToSeedSync(mnemonic, ""));
}

/** Root node from a raw BIP-32 seed (hex). */
export function bip85RootFromSeedHex(seedHex: string): BIP32Interface {
  const clean = seedHex.trim().toLowerCase().replace(/^0x/, "");
  if (!/^[0-9a-f]+$/.test(clean) || clean.length === 0 || clean.length % 2 !== 0) {
    throw new Error("bip85: --seed-hex must be an even-length hex string");
  }
  return btcRootNode(Buffer.from(clean, "hex"));
}

function wordsToBits(words: Bip39WordCount): number {
  return { 12: 128, 15: 160, 18: 192, 21: 224, 24: 256 }[words];
}

/**
 * Derive ONE BIP-85 application artifact from a BIP-32 root node.
 * Pure function of (root, request) — deterministic, offline.
 */
export function deriveBip85(root: BIP32Interface, req: Bip85Request): Bip85Derivation {
  if (req.index < 0 || !Number.isInteger(req.index)) {
    throw new Error(`bip85: index must be a non-negative integer, got ${req.index}`);
  }
  // m/83696968'/{app}'/<app-specific hardened suffixes>/{index}
  let node = root.deriveHardened(BIP85_PURPOSE).deriveHardened(req.app);
  let path = `m/${BIP85_PURPOSE}'/${req.app}'`;

  let secret: string;
  let label: string;
  switch (req.app) {
    case 2: {
      // HD-seed WIF: first 32 bytes of entropy as a compressed WIF.
      node = node.deriveHardened(req.index);
      path += `/${req.index}'`;
      const entropy = bip85Entropy(node);
      const key = entropy.subarray(0, 32);
      if (!tinySecp.isPrivate(key)) {
        throw new Error(`bip85: app 2' derived key is out of secp256k1 range at index ${req.index}`);
      }
      secret = base58CheckEncode(
        Buffer.concat([Buffer.from([0x80]), key, Buffer.from([0x01])])
      );
      label = "HD-seed WIF (compressed)";
      return finish(req, path, entropy, secret, label);
    }
    case 32: {
      // XPRV: first 32 bytes = chain code, second 32 = private key;
      // depth/child/fingerprint forced to zero (spec's reversed order warning honoured).
      node = node.deriveHardened(req.index);
      path += `/${req.index}'`;
      const entropy = bip85Entropy(node);
      const chainCode = entropy.subarray(0, 32);
      const key = entropy.subarray(32, 64);
      if (!tinySecp.isPrivate(key)) {
        throw new Error(`bip85: app 32' derived key is out of secp256k1 range at index ${req.index}`);
      }
      const payload = Buffer.concat([
        XPRV_VERSION,
        Buffer.from([0x00]), // depth 0
        Buffer.alloc(4), // parent fingerprint 00000000
        Buffer.alloc(4), // child number 00000000
        chainCode,
        Buffer.from([0x00]),
        key,
      ]);
      secret = base58CheckEncode(payload);
      label = "XPRV";
      return finish(req, path, entropy, secret, label);
    }
    case 39: {
      // BIP-39 mnemonic: language English (0'), word count, hardened index.
      const words = req.words ?? 12;
      if (!BIP39_WORD_COUNTS.includes(words)) {
        throw new Error(
          `bip85: app 39' words must be one of ${BIP39_WORD_COUNTS.join("/")}, got ${words}`
        );
      }
      node = node.deriveHardened(0).deriveHardened(words).deriveHardened(req.index);
      path += `/0'/${words}'/${req.index}'`;
      const entropy = bip85Entropy(node);
      const keepBytes = wordsToBits(words) / 8; // truncate trailing bytes -> keep leading
      const mnemonicEntropy = entropy.subarray(0, keepBytes);
      secret = entropyToMnemonic(mnemonicEntropy); // bip39 defaults to English
      label = `BIP-39 mnemonic (${words} words, English)`;
      return {
        ...finish(req, path, entropy, secret, label),
        mnemonicValid: validateMnemonic(secret),
      };
    }
    case 128169: {
      // HEX: leading numBytes of the entropy (16..64), hardened index.
      const numBytes = req.hexBytes ?? 32;
      if (!Number.isInteger(numBytes) || numBytes < 16 || numBytes > 64) {
        throw new Error(`bip85: app 128169' hexBytes must be 16..64, got ${numBytes}`);
      }
      node = node.deriveHardened(numBytes).deriveHardened(req.index);
      path += `/${numBytes}'/${req.index}'`;
      const entropy = bip85Entropy(node);
      secret = entropy.subarray(0, numBytes).toString("hex");
      label = `Hex entropy (${numBytes} bytes)`;
      return finish(req, path, entropy, secret, label);
    }
  }
}

function finish(
  req: Bip85Request,
  path: string,
  entropy: Buffer,
  secret: string,
  label: string
): Bip85Derivation {
  return { path, app: req.app, index: req.index, label, entropyHex: entropy.toString("hex"), secret };
}