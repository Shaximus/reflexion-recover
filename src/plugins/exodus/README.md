# Exodus desktop plugin

Recovers the password of an **Exodus** desktop wallet's encrypted seed
(`exodus.wallet/seed.seco`, the SECO v0 container) — one seed covers all of
Exodus's coins (BTC/ETH/etc.), so a single recovery is high leverage. Same
rule as every wallet plugin: **owner-authorized recovery only**.

> Educational / forensic use only. No network, DNS, telemetry, or chain
> queries are ever performed.

## Format (pinned from two independent sources)

- hashcat `tools/exodus2hashcat.py` (the canonical m28200 extractor)
- [00nx/exodus-decryptor](https://github.com/00nx/exodus-decryptor)
  (independent Node reference implementation)

Both agree byte-for-byte. SECO v0 layout (big-endian integers):

| Offset | Field |
|---|---|
| 0 | magic `"SECO"`, version `0`, tag `"seco-v0-scrypt-aes"` (length-prefixed), zero pad to 224 |
| 224 | checksum = `SHA-256(metadata[256] || blobLen[4] || blob)` |
| 256 | metadata: salt(32) @0, N/r/p (u32) @32/36/40, `"aes-256-gcm"` @44, blobKeyIv(12) @76, blobKeyTag(16) @88, blobKeyCiphertext(32) @104, blobIv(12) @136, blobTag(16) @148, zero pad |
| 512 | blob length (u32) + blob |

Decryption chain:

1. `derivedKey = scrypt(password, salt, N, r, p, 32)` — production N=16384, r=8, p=1
2. `blobKey = AES-256-GCM-decrypt(derivedKey, blobKeyIv, blobKeyCiphertext, blobKeyTag)`
3. `plaintext = AES-256-GCM-decrypt(blobKey, blobIv, blob, blobTag)`

**Verification oracle:** the GCM tag on the blob-key unwrap (step 2) — a wrong
password derives a wrong key and the tag fails; no full decryption needed.

## No-password path

When the user never set a custom password, Exodus stores the app passphrase in
the sibling `passphrase.json` (`{"passphrase": ...}`) in plaintext. `decrypt()`
falls back to the stored phrase when the given password fails, so
`recover decrypt seed.seco --password x` still recovers the seed. `verify()`
stays candidate-pure (cracker semantics unchanged).

## GPU fast-path: hashcat mode 28200

`hashcatLine()` emits the exact `exodus2hashcat.py` layout (standard base64):

```
EXODUS:<N>:<r>:<p>:<b64 salt>:<b64 blobKeyIv>:<b64 blobKeyCt>:<b64 blobKeyTag>
```

Pinned against hashcat's `ST_HASH` in `src/modules/module_28200.c`
(`EXODUS:16384:8:1:...`).

## Files

| File | Purpose |
|------|---------|
| `plugin.ts` | `ExodusPlugin` implementing the `WalletPlugin` contract. |
| `vault-parser.ts` | SECO container parser (checksum-validated). |
| `kdf.ts` | scrypt + AES-256-GCM verify/decrypt chain + payload layers. |
| `README.md` | This document. |

## Limitations / TODO

- The blob plaintext is Exodus' **proprietary seed encoding** (optionally
  gzip-wrapped or 4-byte length-prefixed — `decodeSeedPayload()` strips those
  layers). Mapping it to BIP-39 words needs the bitcoin-seed serializer:
  TODO `exodus-seed-decode`. Until then the payload is surfaced as hex
  (terminal-only); a plaintext mnemonic of a BIP-39 word count is reported as
  `mnemonic` when one is found.

## Security invariants

- **Offline only.** No network/DNS/telemetry.
- **No false positives**: GCM tag mismatch ⇒ `found: false`, never a throw.
- Decrypted key material is zeroed; secrets are terminal-only (`reportSecret`).