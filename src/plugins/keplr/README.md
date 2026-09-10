# Keplr Wallet Plugin

Forensic recovery for **Keplr** (Cosmos) browser/extension wallets. A Keplr
wallet stores its encrypted material in the LevelDB record
`vault/userPasswordSalt`. That record is a JSON "vault" that this plugin
parses, verifies against, and decrypts — **fully offline**.

> Educational / forensic use only. Recover access to wallets the owner controls.
> No network, DNS, telemetry, or chain queries are ever performed. Address
> verification is done against the wallet's own stored keys, never a live chain.

## Files

| File | Purpose |
|------|---------|
| `plugin.ts`       | `KeplrPlugin` implementing the `WalletPlugin` contract. |
| `vault-parser.ts` | Normalizes the vault JSON (extracted or plain form) into typed Buffers. |
| `kdf.ts`          | The KDF + fast-path MAC verification + full AES-CTR decryption chain. |
| `README.md`       | This document. |

## Crypto chain (exact)

Keplr encrypts with a four-stage AES-256-CTR cascade guarded by a PBKDF2 MAC.
All inputs are hex-decoded. `derived` is a 32-byte key; every `*Cipher`/`*Salt`
is the value stored in the vault.

### 1. Key derivation

```
derived = PBKDF2-HMAC-SHA256(
    password,
    userPasswordSalt,        // 16-byte salt, hex
    iterations = 4000,
    keyLength = 32 bytes
)
```

### 2. Fast-path MAC verification (the cracker's hot path)

```
mac = SHA256(
    derived[16..32]   // second half of the 32-byte derived key  (derived.subarray(16))
  || passwordCipher[16..32]   // second half of the 32-byte ciphertext (passwordCipher.subarray(len/2))
)
found  = constantTimeEqual(mac, userPasswordMac)
```

This is cheap enough to run millions of times and is the sole gate the cracker
uses. `verify()` returns `{ found: true }` only on an exact, constant-time match
and **never throws** on a wrong password.

### 3. Master password

```
masterPassword = AES-256-CTR-decrypt(derived,        userPasswordSalt, passwordCipher)   // 32 bytes
```

### 4. AES counter

```
aesCounter = AES-256-CTR-decrypt(masterPassword,     aesCounterSalt, aesCounterCipher)   // 16 bytes
```

### 5. Sensitive payload (the mnemonic)

```
sensitiveCipher = keyRing[0].sensitive with the "__uint8array__" prefix removed, hex-decoded
sensitive       = AES-256-CTR-decrypt(masterPassword, aesCounter, sensitiveCipher)
payload         = JSON.parse(sensitive as UTF-8)   // { mnemonic, masterSeedText, ... }
```

The `__uint8array__` prefix is a Keplr serialization artifact marking the value
as a byte array; it is stripped before hex-decoding.

### 6. Address + key derivation (offline)

- **Cosmos address** (coin type 118): computed from the compressed secp256k1
  public key that Keplr stores at `m/44'/118'/0'/0/0`
  (`pubKey-m/44'/118'/0'/0/0` in the vault's non-sensitive `insensitive` block),
  via `@cosmjs/amino` `pubkeyToAddress(..., "cosmos")`.
- **Cosmos private key**: derived from the recovered mnemonic via
  BIP-39 seed → SLIP-10 (`@cosmjs/crypto` `Slip10`, curve `"Bitcoin seed"`,
  path `m/44'/118'/0'/0/0`).

Neither address nor key is ever obtained from a network/chain query.

## Security invariants

- **Offline only.** No network/DNS/telemetry. `verify()` and `decrypt()` are
  pure crypto over locally-held buffers.
- **No false positives / negatives.** Correct password ⇒ `found: true` (MAC
  match); wrong password ⇒ `found: false` (constant-time mismatch), never a throw.
- **Memory safety.** Decrypted intermediate key material
  (`derived`, `masterPassword`, `aesCounter`, ciphertext copies) is zeroed with
  `buf.fill(0)` in a `finally` block. The mnemonic is returned as the single
  intended output and is never written to logs.

## Verified against

The chain is verified against the real oracle
`/home/shax/Desktop/keplr_carved/decrypt_vault.js` +
`vault_extracted.json`: the known password `G0ku_V3g3ta_Jinw00` decrypts to the
mnemonic `fortune balcony kiss bottom dream obey repair legal actress hurdle
offer dry`.
