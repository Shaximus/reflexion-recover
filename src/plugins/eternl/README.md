# Eternl (Cardano) plugin

Recovers the password of an **Eternl** wallet's encrypted root key and
decrypts the root-key material — enough to re-import into cardano-cli/Eternl.
Eternl is the largest Cardano browser wallet. Same rule as every wallet
plugin: **owner-authorized recovery only**.

> Educational / forensic use only. No network, DNS, telemetry, or chain
> queries are ever performed.

## Format

**Crypto scheme — pinned from hashcat mode 37700** ("Cardano Eternl Wallet"):

1. `key = PBKDF2-HMAC-SHA512(password, salt[32], 210012 iterations, 32)`
2. `rootKey = ChaCha20-Poly1305-decrypt(key, nonce[12], ciphertext, tag[16])`

Provenance: hashcat `src/modules/module_37700.c` (`ITER_V2 = 210012`,
`ST_HASH`) and `tools/test_modules/m37700.py`
(`hashlib.pbkdf2_hmac("sha512", ..., 210012, 32)` +
`ChaCha20_Poly1305.new(key, nonce)`). The AEAD primitive itself is pinned
against **RFC 8439 §2.8.2** in `tests/unit/eternl.test.ts` (Node's
`chacha20-poly1305` reproduces the RFC vector exactly).

**Container — documented decision:** the Eternl extension repo is not publicly
searchable, so the real vault's field names could not be pinned this sprint
(R1 predicted this: "Need one real Eternl export/root-key sample to pin field
layout"). The parser accepts the documented synthetic layout with tolerant
aliases; a real export only needs its fields mapped in `vault-parser.ts`:

```json
{
  "salt":  "<hex 32B>",
  "nonce": "<hex 12B>",
  "tag":   "<hex 16B>",        // aliases: authTag, mac
  "encrypted": "<hex>",        // aliases: cipherText, ct
  "iterations": 210012        // optional override
}
```

**Verification oracle:** the Poly1305 tag — a wrong password derives a wrong
key and the AEAD check fails; never throws.

## GPU fast-path: hashcat mode 37700

`hashcatLine()` emits the contiguous-hex body layout from `module_37700.c`:

```
ETERNL:<salt 64 hex><nonce 24 hex><tag 32 hex><ct 330 hex>
```

## Files

| File | Purpose |
|------|---------|
| `plugin.ts` | `EternlPlugin` implementing the `WalletPlugin` contract. |
| `vault-parser.ts` | Vault JSON parser + hashcat line formatter. |
| `kdf.ts` | PBKDF2-SHA512 + ChaCha20-Poly1305 verify/decrypt chain. |
| `README.md` | This document. |

## Limitations / TODO

- **Scope is the root key.** CIP-1852 address regeneration needs an
  ed25519-BIP32 implementation — TODO `eternl-cip1852` (out of scope per the
  task brief; emitting the root key alone unblocks import).
- 210012 PBKDF2 rounds make each CPU candidate ~0.1-0.3 s (comparable to
  MetaMask's 600k-round path); use `--gpu` when hashcat is available.

## Security invariants

- **Offline only.** No network/DNS/telemetry.
- **No false positives**: Poly1305 tag mismatch ⇒ `found: false`, never a throw.
- Root-key bytes are terminal-only (`reportSecret`/privateKeys); never logged.