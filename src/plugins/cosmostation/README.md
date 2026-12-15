# Cosmostation extension plugin

Recovers the password of a **Cosmostation** (Cosmos browser extension) vault
and decrypts the stored mnemonics. Cosmostation announced the sunset of its
wallet services from Sept 1, 2026, so stranded users need offline export/
recovery — this plugin is that path. Same rule as every wallet plugin:
**owner-authorized recovery only** — your vault, your backup, your forgotten
password.

> Educational / forensic use only. No network, DNS, telemetry, or chain
> queries are ever performed.

## Format (source-verified)

Verified directly in
[cosmostation-chrome-extension](https://github.com/cosmostation/cosmostation-chrome-extension)
(`src/utils/crypto/index.ts`, `src/utils/crypto/password.ts`,
`src/pages/account/create-wallet/mnemonic/-entry.tsx`):

| Field | Value |
|---|---|
| `encryptedMnemonic` | `CryptoJS.AES.encrypt(mnemonic, password).toString()` — base64 `"Salted__" \|\| salt(8) \|\| AES-256-CBC ct` |
| `encryptedRestoreString` | `hex(sha512(mnemonic))` — plaintext confirmation oracle |
| `comparisonPasswordHash` | `hex(sha512(password))` — fast-path verification oracle |

KDF (CryptoJS string-key = OpenSSL-compatible): **EVP_BytesToKey with MD5**,
`D_i = MD5(D_{i-1} || password || salt)`; key = `D1||D2` (32 B), IV = `D3`
(16 B). Cipher: AES-256-CBC, PKCS#7. Pinned against real
`openssl enc -aes-256-cbc -md md5` output in
`tests/unit/cosmostation.test.ts`.

## Vault shapes accepted

- `userAccounts[]` array (chrome.storage.local dump; each entry carries
  `encryptedMnemonic` + `encryptedRestoreString`), and/or
- top-level `encryptedMnemonic` (single-account export),
- top-level `comparisonPasswordHash` (optional).

## Verification oracle

1. `sha512(password)` vs `comparisonPasswordHash` (no decryption), then
2. fallback: trial-decrypt + `sha512(plaintext)` vs `encryptedRestoreString`
   (or a BIP-39 word-count gate when no restore string is stored).

## Files

| File | Purpose |
|------|---------|
| `plugin.ts` | `CosmostationPlugin` implementing the `WalletPlugin` contract. |
| `vault-parser.ts` | Normalizes both vault shapes into typed records. |
| `kdf.ts` | EVP_BytesToKey-MD5 + AES-256-CBC verify/decrypt chain. |
| `README.md` | This document. |

## Limitations / TODO

- No hashcat mode: the KDF is a single MD5 pass — the CPU path evaluates it in
  microseconds, so GPU offload buys nothing (`hashcatLine` returns null).
- No address derivation yet (Cosmos address from the recovered mnemonic is a
  possible follow-up reusing the keplr plugin's helpers).

## Security invariants

- **Offline only.** No network/DNS/telemetry.
- **No false positives on wrong passwords**: PKCS#7 failure or restore-string
  mismatch ⇒ `found: false`, never a throw.
- Mnemonics are terminal-only (`reportSecret`); never written to log files.