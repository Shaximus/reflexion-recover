# Aegis Authenticator plugin

Recovers the password of an encrypted **Aegis** 2FA vault and extracts the OTP
entries (TOTP / HOTP / Steam / MOTP / Yandex). Same rule as every wallet plugin
in this toolkit: **owner-authorized recovery only** — your vault, your backup,
your forgotten password.

## Format (Aegis `docs/vault.md`, vault version 1)

```json
{
  "version": 1,
  "header": {
    "slots": [
      {
        "type": 1,
        "uuid": "...",
        "key": "<hex — AES-256-GCM wrapped master key>",
        "key_params": { "nonce": "<hex 12B>", "tag": "<hex 16B>" },
        "n": 32768, "r": 8, "p": 1,
        "salt": "<hex 32B>"
      }
    ],
    "params": { "nonce": "<hex 12B>", "tag": "<hex 16B>" }
  },
  "db": "<base64 — AES-256-GCM ciphertext of the vault JSON>"
}
```

Decryption chain (identical to Aegis' own `docs/decrypt.py`):

1. `slotKey = scrypt(password, salt, N=n, r, p, 32)`
2. `masterKey = AES-256-GCM-decrypt(slot.key, slotKey, key_params.nonce, key_params.tag)`
3. `dbJson   = AES-256-GCM-decrypt(base64decode(db), masterKey, params.nonce, params.tag)`

Note the encodings: nonces/tags/keys/salts are **hex**, the `db` ciphertext is
**base64**.

## Verification oracle

The GCM auth tag on the wrapped master key. A wrong password derives a wrong
slot key and the tag check fails — `verify()` returns `{ found: false }` without
throwing. Because the oracle is an AEAD tag (forgery probability ~2⁻¹²⁸), a
verified password is cryptographic proof on its own: unlike HD wallets there is
no address to re-derive, so the `--expected-address` secondary check does not
apply to this plugin.

## Where secrets go

| Material | Destination |
|---|---|
| Base32 OTP secrets | `DecryptionResult.privateKeys` → **terminal only** via `logger.reportSecret` (guide §8.4). Never logged, never in reports. |
| Entry metadata (issuer, name, type, digits, period, …) | `DecryptionResult.raw.entries` — secrets stripped |
| `mnemonic` / `addresses` | always `null` / `[]` (a 2FA vault has neither) |

## Limits

- **Biometric slots** (type 2, Android Keystore-backed) cannot be unlocked
  offline — counted (`biometricSlots`) and skipped. If a vault has *only*
  biometric slots, `parse()` throws a clear error.
- **Unencrypted vaults** (`slots: null`, `params: null`) need no password —
  `parse()` says so instead of pretending to crack them.
- scrypt runs **synchronously** (`scryptKeySync`) because the cracker's
  `verifyBatch` path is sync; `maxmem` headroom is set explicitly since Aegis'
  default N=32768, r=8 sits exactly at Node's default scrypt memory ceiling.

## Usage

```
recover identify aegis-backup.json
recover crack aegis-backup.json profile.json
recover decrypt aegis-backup.json --password "<pw>"
```
