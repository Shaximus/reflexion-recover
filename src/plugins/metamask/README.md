# MetaMask Wallet Plugin

Forensic recovery for **MetaMask** (browser) wallets. A MetaMask wallet stores
its encrypted vault in the Chrome/LevelDB record `KeyringController` (under
`Local Extension Settings/<extension-id>/`). That record's value is a JSON
string that this plugin parses, verifies against, and decrypts — **fully offline**.

> Educational / forensic use only. Recover access to wallets the owner controls.
> No network, DNS, telemetry, or chain queries are ever performed. Address
> verification is done against the wallet's own recovered key material, never a
> live chain.

## Files

| File | Purpose |
|------|---------|
| `plugin.ts`       | `MetamaskPlugin` implementing the `WalletPlugin` contract. |
| `vault-parser.ts` | Normalizes the vault JSON (modern `crypto{}` or legacy `data{}` shape) — and a Chrome LevelDB directory via `classic-level` — into typed Buffers. |
| `kdf.ts`          | The KDF + fast-path GCM verification + full AES-256-GCM decryption chain. |
| `README.md`       | This document. |

## Where the vault lives

Chrome persists the extension's state in a LevelDB directory
(`.../Local Extension Settings/<extension-id>/`). The encrypted vault is the
value of the `KeyringController` key. Two on-disk shapes exist across
MetaMask versions:

```jsonc
// modern (obsidian "crypto")
{ "id": "...", "version": 3,
  "crypto": { "cipherText": "<hex>", "cipher": "aes-256-gcm", "iv": "<hex>",
              "kdf": "pbkdf2",
              "kdfparams": { "prf": "hmac-sha256", "dklen": 32,
                             "salt": "<hex>", "c": 600000 },
              "mac": "<hex>", "version": 3 } }

// legacy (obsidian "data")
{ "id": "...", "version": 3,
  "data": { "data": "<hex>", "iv": "<hex>", "salt": "<hex>",
            "cipherlib": "crypto", "ciphername": "aes-256-gcm",
            "mac": "<hex>", "iterations": 600000 } }
```

`parse()` accepts the raw vault JSON directly (text / buffer / a file). A
Chrome LevelDB **directory** must be read with the async
`readVaultFromLevelDb(path)` helper (in `vault-parser.ts`), because LevelDB
reads are asynchronous and `parse()` is synchronous. In practice a Chrome-locked
LevelDB often cannot be opened at all, so the recommended forensic path is to
extract the `KeyringController` value first (e.g. with a LevelDB tool) and feed
it to `parse()` as text/buffer.

## Crypto chain (exact, guide §6.4)

### 1. Key derivation — the slow step

```
derived = PBKDF2-HMAC-SHA256(password, salt, iterations = 600000, keyLength = 32)
```

**600000 iterations** is MetaMask's real default. That is ~**150× slower** than
Keplr's 4000-iteration derive, which is precisely why **candidate quality
matters**: each `verify()` here is ~150× a Keplr `verify()`. The plugin honors
whatever iteration count the vault carries (`kdfparams.c` / `data.iterations`),
defaulting to 600000 when absent. (Test fixtures use 4000 to keep the suite fast;
a real 600000-iteration round-trip is exercised once in the unit test.)

### 2. Fast-path verification — the GCM tag IS the verification

```
found = AES-256-GCM-decrypt(derived, iv, cipherText, mac).valid
```

This is **fundamentally different from Keplr**. Keplr carries a *separate*
SHA256 MAC and an AES-**CTR** chain that never fails on a wrong key. MetaMask
uses AES-256-**GCM**, whose 16-byte authentication tag (`mac`) is the
verification itself:

- **Correct password** → correct `derived` → the GCM tag validates →
  `decipher.final()` succeeds → `valid: true` → `found: true`.
- **Wrong password** → wrong `derived` → the GCM tag does **not** validate →
  `decipher.final()` **throws** → the throw is caught and reported as
  `valid: false` → `found: false`.

So `verify()` is a pure fast path that **never throws** on a wrong password, and
a wrong password can never produce a false positive. The Keplr SHA-MAC logic is
**not** ported here.

### 3. Full decryption

```
plaintext = AES-256-GCM-decrypt(derived, iv, cipherText, mac)
keyring   = JSON.parse(plaintext)   // e.g. [{ "type": "HD Key Tree", "data": { "mnemonic": "..." } }]
mnemonic  = keyring["HD Key Tree"].data.mnemonic
```

### 4. Address derivation (offline, BIP-44 `m/44'/60'/0'/0/0`, secp256k1)

The recovered mnemonic is turned into an Ethereum address entirely offline.

**ethers v6 quirk.** `ethers` v6 removed the convenient helpers this used to rely
on:

- `HDNodeWallet.fromMnemonic("<string>")` throws `mnemonic.computeSeed is not a
  function` (it expects an ethers `Mnemonic` object, not a string);
- `HDNodeWallet.getSeedFromMnemonic(...)` does not exist.

The working path is to go through the **BIP-39 seed**:

```js
import { mnemonicToSeedSync } from "bip39";
import { HDNodeWallet } from "ethers";
const seed = mnemonicToSeedSync(mnemonic, "");          // BIP-39 seed (empty passphrase)
const wallet = HDNodeWallet.fromSeed(seed).derivePath("m/44'/60'/0'/0/0");
const address = wallet.address;     // 0x...
const privKey = wallet.privateKey; // 0x...
```

This is the same derivation `src/decrypt/verifier.ts` uses for the `eth`
chain, so the plugin and the independent verifier agree.

## hashcat note

There is **no dedicated hashcat mode in this toolkit's bridge for MetaMask**
(the bridge supports BIP-38 `-m 13100` and Bitcoin Core `-m 11300`). Because the
verification is a GCM auth tag (not a hash), and the KDF is 600000-iteration
PBKDF2-HMAC-SHA256, a GPU fast-path is not wired up. The 600K iteration cost
makes the CPU `verify()` slow per candidate — so the practical mitigation is
**candidate quality**, not a hashcat offload: give the engine high-probability
candidates (the real password, then curated wordlists) rather than spraying
millions.

## Security invariants

- **Offline only.** No network/DNS/telemetry. `verify()` and `decrypt()` are
  pure crypto over locally-held buffers. Address derivation is from the recovered
  mnemonic, never a chain query.
- **No false positives / negatives.** Correct password ⇒ `found: true` (GCM tag
  validates); wrong password ⇒ `found: false` (GCM tag fails → caught), never a
  throw.
- **Memory safety.** The derived key is zeroed with `buf.fill(0)` in a `finally`
  block after every `verify()`/`decrypt()`. The mnemonic is returned as the
  single intended output and is never written to logs.

## Verified against

The synthetic fixtures in `tests/fixtures/metamask` are generated by
`scripts/gen-metamask-fixture.ts` with the **same** PBKDF2-HMAC-SHA256 +
AES-256-GCM chain the plugin implements (modern `crypto{}`, legacy `data{}`, and
a real 600000-iteration vault), so verify/decrypt round-trip offline and the
derived `m/44'/60'/0'/0/0` address matches the offline derivation.
