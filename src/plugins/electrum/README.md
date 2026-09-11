# Electrum Bitcoin-Wallet Plugin

Forensic recovery for **Electrum** Bitcoin wallets whose encrypted keystore
secret is stored in the wallet JSON (default
`~/.electrum/wallets/default_wallet`). The plugin parses the JSON, **detects
which encryption scheme the file uses**, verifies a candidate password on a
**fast path**, and decrypts the secret — **fully offline**.

> Educational / forensic use only. Recover access to wallets the owner controls.
> No network, DNS, telemetry, or chain queries are ever performed. Address
> verification is done against the wallet's own recovered keys, never a live
> chain.

## Files

| File | Purpose |
|------|---------|
| `plugin.ts`        | `ElectrumPlugin` implementing the `WalletPlugin` contract. |
| `wallet-parser.ts` | Parses the JSON, **detects the scheme** (modern / keystore / legacy), and normalizes the modern `crypto` blob into Buffers. |
| `kdf.ts`           | The PBKDF2-HMAC-SHA512 + HMAC-SHA256-MAC + AES-256-CBC verify/decrypt chain (modern scheme); documents the older schemes. |
| `README.md`        | This document. |

## Version variance (important — read this)

Electrum's wallet JSON has changed across major releases. A plugin must **detect
the scheme from the JSON fields** and apply the right KDF/MAC. The scheme is
inferred from these fields:

| Scheme | Electrum version | Detecting JSON fields | Status |
|--------|------------------|-----------------------|--------|
| **modern**  | 4.0+          | top-level `crypto` with `c`, `mac`, `salt`, `iv`, `iterations` (type `pbkdf2_pbhmac_sha512`) | **Fully implemented** (verify + decrypt) |
| **keystore** | 2.8 – 3.x     | `keystore` with `xprv_encrypted` (and/or a nested `crypto`) | **Detected only** — deferred to `hashcat -m 16600` |
| **legacy**  | pre-2.8       | top-level `encseed` + `hmac_seed` (+ `seed_version`) | **Detected only** — deferred to `hashcat -m 16600` |
| **unknown** | —             | `wallet_type` present but no recognized encrypted blob | Detected by the identifier; not decryptable here |

Because the exact scheme varies across these releases, **the GPU fast-path is
`hashcat -m 16600`** ("Electrum Wallet"), which covers all of them via its
Salt-Types:

- **Salt-Type 1** → modern `crypto` blob (this plugin's native path).
- **Salt-Type 2** → pre-2.8 `encseed` / `hmac_seed` (seed_version 1).
- **Salt-Type 3/4** → 2.8–3.x `xprv_encrypted`.
- **Salt-Type 5** → the `crypto` blob without a `mac` (older 4.0 layout).

For a real wallet of the older schemes, extract the salt/iv/cipher/mac and feed
it to `hashcat -m 16600` (see below) — that is the correct tool for the
millions-of-candidates hot loop, and it is battle-tested against all variants.

## The modern scheme (4.0+, implemented)

The modern wallet carries a `crypto` block:

```json
{
  "wallet_type": "standard",
  "keystore": { "type": "bip32", "seed_encrypted": true },
  "crypto": {
    "iterations": 1024,
    "salt": "<16-byte hex>",
    "type": "pbkdf2_pbhmac_sha512",
    "c":  "<ciphertext hex>",
    "iv": "<16-byte hex>",
    "mac": "<32-byte hex>"
  }
}
```

### 1. Key derivation

```
derivedKey = PBKDF2-HMAC-SHA512(password, salt, iterations, dklen=64)   // 64 bytes
aesKey     = derivedKey[0:32]
macKey     = derivedKey[32:64]
```

### 2. Fast-path verification (the cracker's hot path)

```
mac  = HMAC-SHA256(macKey, ciphertext)
found = constantTimeEqual(mac, crypto.mac)
```

The MAC is computed over the **ciphertext**, not the plaintext, so `verify()`
runs a single PBKDF2 + one HMAC and **never touches AES decryption**. It returns
`{ found: true }` only on an exact constant-time match and **never throws** on a
wrong password.

### 3. Full decryption

```
plaintext = AES-256-CBC-Decrypt(aesKey, iv, ciphertext)   // the keystore secret
secret    = JSON.parse(plaintext)   // { mnemonic, seed, xprv, ... }
```

`ciphertext` is the `c` field; `plaintext` is the keystore secret. The derived
key is zeroed in a `finally` block. A wrong password yields garbage bytes
(AES-CBC never fails on length), so an unparseable secret surfaces as empty
fields rather than a throw.

### 4. Address re-derivation (offline)

From the recovered **mnemonic** the plugin re-derives the BIP-44
`m/44'/0'/0'/0/0` key offline via `bip39` → seed → SLIP-10 (Secp256k1) →
`@noble/curves` → `hash160`, then:

- **Legacy P2PKH** (`1…`) via `bitcoinjs-lib` `address.toBase58Check(hash160, 0x00)`.
- **Native SegWit P2WPKH** (`bc1…`) via `address.toBech32(hash160, 0, "bc")`.

The recovered `xprv` and `seed` are returned in `DecryptionResult.xprv` / `raw`.
No chain query is ever made.

## The older schemes (documented; detected, not decrypted here)

### Pre-2.8 — `encseed` / `hmac_seed` (seed_version 1)

```json
{ "encseed": "<hex>", "seed_version": 1, "hmac_seed": "<hex>", ... }
```

```
derived   = PBKDF2-HMAC-SHA512(password, "<seed-version salt>", 135000, 58)
encseed   = AES-256-CBC(derived[0:32], zero-IV, seed)
hmac_seed = HMAC-SHA512(derived[32:64], encseed)
```

Detects as scheme `legacy`. The native `verify()` returns `{ found: false }`
and `decrypt()` returns an empty result (with `raw.supported: false`); route
this to `hashcat -m 16600` (Salt-Type 2).

### 2.8 – 3.x — `keystore.xprv_encrypted`

```json
{ "keystore": { "xprv_encrypted": "<hex>", "crypto": { "salt":..., "iv":..., "c":..., "mac":... } } }
```

Same AES-256-CBC + PBKDF2-HMAC-SHA512 core as modern, but the MAC is
`HMAC-SHA512` over the encrypted xprv and the plaintext is an `xprv` string.
Detects as scheme `keystore`; route to `hashcat -m 16600` (Salt-Type 3/4).

## GPU fast-path (all schemes)

```bash
# 1. Pull the fields out of the wallet JSON:
python3 -c "import json,sys; d=json.load(open(sys.argv[1])); c=d.get('crypto') or {}; print(c.get('salt'), c.get('iv'), c.get('c'), c.get('mac'), c.get('iterations'))" wallet.json

# 2. hashcat -m 16600 (Electrum Wallet). Choose the Salt-Type for the scheme
#    above; the -S salt flag takes "<hex salt>:<hex iv>:<hex cipher>:<hex mac>".
hashcat -m 16600 -a 0 hashcat/electrum.txt wordlist.txt -S <salt>:<iv>:<c>:<mac>
```

The native `verify()` above reproduces the **Salt-Type 1** (modern) verdict
deterministically, so you can confirm a candidate offline before trusting the
GPU result.

## Security invariants

- **Offline only.** No network/DNS/telemetry. All methods are pure crypto over
  locally-held buffers.
- **No false positives / negatives.** Correct password ⇒ `found: true`; wrong
  password ⇒ `found: false` (constant-time MAC mismatch), never a throw.
- **Scheme-safe.** `verify()` / `decrypt()` only act on the fully-implemented
  modern scheme; older schemes return `{ found: false }` / an empty result
  instead of miscomputing.
- **Memory safety.** The derived key is zeroed with `buf.fill(0)` in a `finally`
  block. Decrypted intermediate material is not logged.

## Verified against

The chain is verified against the synthetic fixture
`tests/fixtures/electrum/test-wallet.json` (generated by
`scripts/gen-electrum-fixture.ts` with the **same** modern scheme): the known
password `Electrum_T3st_2025` verifies, decrypts to the keystore secret
(`mnemonic` / `seed` / `xprv`), and re-derives the matching legacy
(`1Lq…`) + segwit (`bc1q…`) addresses. A PBKDF2-HMAC-SHA512 KDF vector and a
MAC check (correct ⇒ match, wrong ⇒ mismatch) are also covered.
