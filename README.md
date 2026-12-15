# reflexion-recover

Modular, **offline-only** command-line toolkit for recovering access to
cryptocurrency wallets whose owner has forgotten their password.

> **Legitimate use only.** This tool recovers wallets the *owner* controls but has
> lost the password to. It performs no action that would not already be possible for
> a wallet owner with the correct password. See `LICENSE`.

---

## Why it exists

Most "lost crypto" cases are forgotten passwords on software wallets, not
hardware-exploit jobs. The addressable market is thousands of ordinary people with
forgotten Electrum / Bitcoin Core / MetaMask / Keplr passwords on significant
balances. Existing recovery firms mostly run hashcat with standard wordlists.

This toolkit is purpose-built: it **profiles the client's password habits**,
generates **targeted** candidates (not a blind full-space brute force), and
**cryptographically verifies** them against the wallet's KDF — with a mandatory
independent secondary verification so a wrong answer can never reach a client.

---

## Design principles

1. **Plugin architecture** — each wallet type is a plugin implementing `WalletPlugin`.
   Adding a new wallet type requires **zero** changes to the core pipeline.
2. **Separation of concerns** — the candidate generator knows nothing about wallets;
   the cracker knows nothing about password psychology.
3. **Fail-safe verification** — every crack result passes an **independent** address
   re-derivation before it is ever reported. False positives are unacceptable.
4. **Audit trail** — every session is logged; the found password/mnemonic are **never**
   written to logs (terminal only).
5. **Offline-only** — no network calls during cracking or decryption. Address
   verification compares against a *client-provided* expected address, never a chain query.

---

## Usage

```
recover identify <file>                 # auto-detect wallet type
recover intake --output profile.json    # interactive password profiling
recover crack <wallet-file> <profile>   # targeted cracking pipeline
recover decrypt <wallet-file> --password <pw> [--expected-address <addr>]
recover forensics <image>              # carve wallet files from disk images (Phase 3)
recover report <session-dir> --format md  # client deliverable
recover seed-recover --phrase-file <path> --address <addr> --coin <btc|eth|cosmos>  # recover a BIP-39 mnemonic with 1-4 unknown words
recover passphrase-crack --mnemonic-file <path> --address <addr> --coin <btc|eth|cosmos> --profile <profile.json>  # recover a forgotten BIP-39 passphrase (25th word)
recover path-scan --mnemonic-file <path>  # derive addresses across ALL standard derivation paths (offline)
recover brain-crack --address <addr> --coin <btc|eth> --profile <profile.json>  # recover a brain-wallet passphrase (key = SHA256(passphrase))
recover artifacts <path...>             # scan local secret-bearing artifacts for mnemonics and raw keys (offline, read-only)
recover key-forensics --key <damaged-key>  # recover key material without brute force: WIF/xprv repair, nonce reuse, BIP-85
recover solana --keypair <file|secret>  # import a Solana keypair export and emit the Phantom-format private key
```

All secret-carrying commands (`seed-recover`, `passphrase-crack`, `path-scan`,
`key-forensics`) accept their secret via `--<flag>-file` (recommended; `chmod 600`)
or `--<flag>-stdin` instead of a literal argv value: argv is visible in `ps aux`
and lands in shell history. `seed-recover` uses the `--phrase-*` family and,
for the optional 25th word, `--passphrase-*`; `passphrase-crack` and
`path-scan` use `--mnemonic-*` (path-scan also takes `--passphrase-*`); `key-forensics` has only the mnemonic family (`--mnemonic-*`,
bip85 mode) — its `--key` and `--seed-hex` ride argv with no file/stdin form.

Network forensics (see `docs/NETFORENSICS.md`):

```
recover meter capture --window 600 --output ./evidence   # sealed on-device window (USB adb)
recover meter account <pcap>                             # wire ground-truth accounting
recover meter delta <pcap> --netstats <file> --out delta.md  # wire-vs-meter finding
recover tdecrypt keys <xfrm-dump> --out sas.json         # IPsec SAs + keys from kernel state
recover tdecrypt esp <pcap> --keys sas.json --out inner.pcap # pure-TS ESP unwrap (CBC/GCM)
recover tdecrypt tls <pcap> --keylog <file>              # TLS keylog pairing (via tshark)
```

### End-to-end (verified)

```
$ recover identify tests/fixtures/keplr/test-vault.json
Wallet type: keplr  (confidence 0.97)

$ recover decrypt tests/fixtures/keplr/test-vault.json --password "..." --expected-address cosmos1...
✓ CONFIRMED — recovery verified against cosmos1...
  independent re-derivation (cosmos @ m/44'/118'/0'/0/0) matches client-provided address
  recovered mnemonic (terminal only): ...
```

## Supported wallet types

| Phase | Wallet | KDF | Status |
|---|---|---|---|
| 1 | **Keplr** (Cosmos) | PBKDF2-SHA256 (4000) + AES-256-CTR | ✅ **done, oracle-verified** |
| 2 | **Bitcoin Core** `wallet.dat` | SHA-512 stretch + AES-256-CBC | 🔜 |
| 2 | **Electrum** | PBKDF2 / AES | 🔜 |
| 3 | **MetaMask** | PBKDF2-SHA256 (600000) + AES-256-GCM | 🔜 |
| 3 | **BIP-38** paper wallet | scrypt + AES-256-CBC | 🔜 |
| 3 | **Aegis** 2FA vault (TOTP/HOTP) | scrypt (32768/8/1) + AES-256-GCM | ✅ **done, oracle-verified** |

## Throughput (measured on Ryzen 9950X, 32 logical cores)

| Wallet | H/s (1 worker) | ~H/s (32 workers) |
|---|---|---|
| Keplr (4000 iter) | ~2,990 | ~88,000 |
| MetaMask (600,000 iter) | ~20 | ~600 (candidate *quality* is everything here) |
| BIP-38 (scrypt) | — | GPU-bound via hashcat bridge (Phase 3) |

Because the candidate list is *targeted* (behavioral, not blind), a well-profiled
target is typically low-millions of candidates — cracked in seconds.

## Development

```
pnpm install   # or: npm install
npm test        # vitest
npm run build   # tsup → dist/index.js
npm run benchmark
```

## Security requirements

- No network calls during cracking/decryption (guide §8.3).
- Sensitive buffers zeroed after use (§8.2).
- `recover wipe <session-dir>` overwrites every file (3 random passes, fsynced)
  **before** unlinking it, then removes the empty directory tree (§8.1) — a
  shred-equivalent, never a plain `rm`. It refuses any target that resolves
  outside the session root (path-traversal guard) and never follows symlinks.
  `--dry-run` previews the wipe without touching anything.
- The report is delivered as **Markdown + an AES-256-GCM `.enc` blob**
  (credentials sealed behind a client-chosen protection password). PDF is an
  optional convenience layer: `recover report --format pdf` renders via md-to-pdf
  and **degrades gracefully** to the Markdown + `.enc` deliverable if the
  renderer is unavailable — it never fails the run and never leaks the secret.
- Client data never leaves the machine; the found password/mnemonic are terminal-only.

---

*Proprietary — Reflexion Software (Numbered Company, AB, Canada). Unlicensed.*
