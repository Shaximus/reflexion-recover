# Bitcoin Core `wallet.dat` Plugin

Forensic recovery for **Bitcoin Core** wallets whose encrypted master key is
stored in `~/.bitcoin/wallets/*/wallet.dat`. The plugin parses the `mkey`
(master-key) record, verifies a candidate password on a **fast path**, and
decrypts the master key (and any `ckey` private keys) — **fully offline**.

> Educational / forensic use only. Recover access to wallets the owner controls.
> No network, DNS, telemetry, or chain queries are ever performed. Address
> verification is done against the wallet's own recovered keys, never a live chain.

## Files

| File | Purpose |
|------|---------|
| `plugin.ts`         | `BitcoinCorePlugin` implementing the `WalletPlugin` contract. |
| `wallet-dat-parser.ts` | Extracts the `mkey` record from JSON, SQLite, and (best-effort) BerkeleyDB. |
| `kdf.ts`            | The PBKDF2-HMAC-SHA512 + AES-256-CBC verify/decrypt chain. |
| `README.md`         | This document. |

## Storage formats

Bitcoin Core stores the wallet in `wallet.dat` in one of two formats:

| Format | Magic | Notes |
|--------|-------|-------|
| **BerkeleyDB 4.8** | `\x00\x05\x31\x16` | Most common / historical. |
| **SQLite** | `SQLite format 3\0` | Newer (2023+), `wallet.sqlite`. |

The interesting record is the **`mkey`** (encrypted MASTER KEY). Modern (2020+)
wallets store it as a **JSON record** embedded in the DB:

```json
{
  "strEncryptSetting": "AES_256",
  "nDeriveIterations": 25000,
  "strEncryptionSalt":    "<hex>",   // salt to derive the master-key cipher key
  "strEncryptionKey":     "<hex>",   // ciphertext of the 32-byte master key
  "strMasterkeySalt":    "<hex>",   // salt for the checksum
  "strMasterkeyChecksum": "<hex>"   // fast-path verification vector
}
```

Individual keys are stored as **`ckey`** records, each encrypted with the master
key. Recovering the master key lets the plugin decrypt them.

## Crypto chain (exact, as implemented)

### 1. Key derivation

```
derivedKey = PBKDF2-HMAC-SHA512(password, strEncryptionSalt, nDeriveIterations, 32)
checksum   = PBKDF2-HMAC-SHA512(password, strMasterkeySalt,  nDeriveIterations, 32)
```

### 2. Fast-path verification (the cracker's hot path)

```
found = constantTimeEqual(
    PBKDF2-HMAC-SHA512(password, strMasterkeySalt, nDeriveIterations, 32),
    strMasterkeyChecksum
)
```

A single PBKDF2 (no AES). `verify()` returns `{ found: true }` only on an exact,
constant-time match and **never throws** on a wrong password.

### 3. Full decryption

```
masterKey = AES-256-CBC-Decrypt(derivedKey, IV, strEncryptionKey)   // 32 bytes
privKey   = AES-256-CBC-Decrypt(masterKey, ckeyIV, ckey.encryptedKey)  // per ckey
```

The recovered master key (and private keys) are the output. A wrong password
fails the PKCS#7 padding check, so the decrypt is **defensive** — it returns an
empty result rather than throwing.

### 4. Address re-derivation (offline)

From a recovered 32-byte secp256k1 private key, the plugin derives:

- **Legacy P2PKH** (`1…`) via `bitcoinjs-lib` `address.toBase58Check(hash160, 0x00)`.
- **Native SegWit P2WPKH** (`bc1…`) via `address.toBech32(hash160, 0, "bc")`.

Both are computed entirely offline; no chain query is ever made.

## Version variance (important)

Bitcoin Core's `wallet.dat` crypto has shifted across releases:

- **KDF**: the guide specifies `PBKDF2-HMAC-SHA512` for the modern `AES_256`
  setting; older schemes and the classic path use different stretching. This
  plugin implements the `AES_256` / SHA512 variant.
- **IV**: classic records use a fixed 16-byte zero IV; some records carry an
  explicit IV. This plugin uses the zero IV for the synthetic fixture and
  accepts a per-ckey IV for ckey decryption.
- **Encoding**: salts are stored as hex; `strEncryptionKey` /
  `strMasterkeyChecksum` may be base64. The parser decodes a field as hex when
  it is pure even-length hex, otherwise as base64.

Because the exact scheme varies, **the GPU fast-path is `hashcat -m 11300`**
(Bitcoin/Litecoin wallet.dat). The native `verify()` above reproduces the same
verdict deterministically for the supported `AES_256` / SHA512 layout.

## BerkeleyDB limitation

BerkeleyDB 4.8 page parsing is complex. The parser's BerkeleyDB support is
**best-effort**: it scans the raw bytes for a JSON `mkey` block rather than
decoding the full BDB page structure. The **JSON** and **SQLite** paths are
exact. A real BerkeleyDB `wallet.dat` may not always yield a clean mkey from a
byte scan; in that case prefer `hashcat -m 11300` or the SQLite/JSON export.

## Security invariants

- **Offline only.** No network/DNS/telemetry. All methods are pure crypto over
  locally-held buffers.
- **No false positives / negatives.** Correct password ⇒ `found: true`; wrong
  password ⇒ `found: false` (constant-time mismatch), never a throw.
- **Memory safety.** The derived key is zeroed with `buf.fill(0)` in a `finally`
  block. Decrypted intermediate material is not logged.

## Verified against

The chain is verified against the synthetic fixture
`tests/fixtures/bitcoin-core/wallet-mkey.json` (generated by
`scripts/gen-bitcoin-core-fixture.ts` with the same scheme): the known password
`BitcoinCore_Wallet_2020` decrypts to the master key, recovers the `ckey`
private key, and re-derives the matching legacy + segwit addresses.

## Bitcoin Core forks: Dogecoin / Litecoin wallet.dat (task-h H6)

Dogecoin, Litecoin and most Bitcoin forks reuse Bitcoin Core's BDB `wallet.dat`
structure unchanged, and this plugin's key extraction is **chain-agnostic**:

- The `mkey` record (PBKDF2-HMAC-SHA512 → AES-256-CBC master key) and the
  `ckey` records (AES-256-CBC private keys under the master key) carry **no
  chain-specific fields** — the same code recovers the raw 32-byte private keys
  from an LTC or DGE `wallet.dat`. Hashcat's `-m 11300` documents the same:
  "Bitcoin / Litecoin wallet.dat".
- What differs per chain is only the **address-encoding layer**: `deriveBitcoinAddresses()`
  above hardcodes the Bitcoin mainnet prefixes (`1...` P2PKH via
  `bitcoin.pubKeyHash`, `bc1...` bech32). Litecoin/Dogecoin addresses would need
  their own version bytes / bech32 HRPs (LTC: `ltc1...`; DGE has no segwit).

**Decision (H6):** keys from LTC/DGE `wallet.dat` files are fully covered by
this plugin today — `recover crack`/`decrypt` on such a file recovers the
private keys, which import into any LTC/DGE client. Address re-derivation for
altcoins is intentionally NOT implemented (a wallet.dat does not record which
chain produced it, so a chain hint would be required — low value, per the
task brief's "do not gold-plate"). The recovered private keys are the
spend-relevant output; addresses can be re-derived by the destination wallet.
