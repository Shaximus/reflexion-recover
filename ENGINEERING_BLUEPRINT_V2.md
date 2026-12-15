# Engineering Blueprint v2: Recovery Surface Expansion

**Target executor:** Lumina (Qwen4 35B)
**Project root:** `/home/shax/Projects/tools/crypto-recovery/`
**Branch:** create `feature/recovery-surface-v2` from current HEAD
**Predecessor:** `ENGINEERING_BLUEPRINT.md` (GPU + candidate gen, fully shipped)

Five deliverables: (A) BIP-39 partial mnemonic recovery, (B) BIP-39 passphrase (25th word) recovery, (C) derivation path scanner, (D) brain wallet recovery, (E) forensic mnemonic/key carving. Plus a research directive (R) to discover additional methods.

Build in order A → B → C → D → E. Run `npm test` after each file change and do not proceed if tests regress. The existing 3 pre-existing failures (Keplr oracle fixtures + better-sqlite3) are sanctioned — ignore them.

**Offline constraint:** the tool makes ZERO network calls. Every new module must be pure local crypto / file I/O. Balance-checking against blockchain APIs is OUT OF SCOPE for this blueprint (it violates the offline guarantee). Derivation path scanning derives addresses locally — it does NOT query any network.

**Security constraint:** NEVER print mnemonics, private keys, or passwords to log files. Terminal-only via `logger.reportSecret()`. Follow the existing pattern in `src/cli/commands/crack.ts`.

---

## RESEARCH DIRECTIVE (R): Three Subagents

Before starting implementation, dispatch exactly 3 research subagents. Each searches for additional cryptographic recovery methods that could expand the tool's recovery surface. Collect their findings, then evaluate which are feasible to add during this sprint (simple + high-value) versus which should be deferred. Add any feasible discoveries as additional deliverables AFTER E.

### R1: Wallet Format Recovery Methods
Research recovery techniques specific to cryptocurrency wallet formats NOT already supported (Keplr, Bitcoin Core, Electrum, MetaMask, BIP-38, Aegis). Focus on:
- Monero wallet recovery (`.keys` files, view-key-only restoration)
- Solana wallet formats (Phantom, Solflare keypair JSON)
- Cardano/Daedalus wallet recovery
- Ledger/Trezor backup file formats (if any unencrypted export formats exist)
- Cosmos ecosystem beyond Keplr (Cosmostation, Leap)
- Any wallet format where the encryption is weaker than expected

### R2: Cryptographic Side-Channel & Structural Recovery
Research non-brute-force recovery techniques:
- Partial key reconstruction (e.g., known bits of a private key + secp256k1 lattice attacks)
- ECDSA nonce reuse / weak-nonce recovery from signed transactions
- Shamir Secret Sharing (SLIP-39) partial share recovery
- Multi-sig partial key scenarios
- BIP-85 derived entropy recovery (parent seed → child application seeds)
- WIF (Wallet Import Format) checksum-aided recovery for partial private keys

### R3: Storage & Artifact Recovery Vectors
Research where wallet material persists outside the wallet file itself:
- Browser localStorage/IndexedDB remnants (MetaMask, Keplr, Phantom)
- Clipboard history databases (Linux: klipper, clipman; macOS: pasteboard; Windows: clipboard history)
- Shell history (`~/.bash_history`, `~/.zsh_history`) where users pasted mnemonics
- Password manager export formats (KeePass, Bitwarden, 1Password CSV/JSON exports)
- Note-taking app databases (Apple Notes, Google Keep, Samsung Notes SQLite)
- Screenshot OCR (users photograph their seed phrases)
- QR code scanning in image files (some wallets export keys as QR)

Each subagent returns a structured report: `{ method: string, feasibility: "easy"|"medium"|"hard", value: "high"|"medium"|"low", description: string, implementation_notes: string }[]`. Merge the three reports, sort by feasibility × value, and append any "easy + high" or "easy + medium" items as deliverables F, G, etc.

---

## DELIVERABLE A: BIP-39 Partial Mnemonic Recovery

### Context

A user has a BIP-39 mnemonic (12 or 24 words) with 1–3 words missing, illegible, or in unknown positions. The tool generates candidate phrases, validates the BIP-39 checksum, derives addresses, and compares against a known address the user provides.

The `bip39` npm package is already a dependency. It provides `validateMnemonic()`, `mnemonicToSeedSync()`, and the English wordlist (2048 words).

### A1. New CLI command: `recover seed-recover`

**File:** `src/cli/commands/seed-recover.ts` (NEW)

Register this command in `src/cli/index.ts` alongside the existing commands.

```
recover seed-recover \
  --phrase "word1 word2 ? word4 ... word12" \
  --address <known-address> \
  --coin <btc|eth|cosmos|...> \
  [--positions "3,7"]          # optional: constrain which positions are unknown
  [--passphrase <bip39pass>]   # optional: BIP-39 passphrase (25th word)
  [--no-gpu]
```

Arguments:
- `--phrase`: the partial mnemonic. Unknown words are marked with `?`. Example: `"fortune ? kiss bottom dream obey ? legal actress hurdle offer dry"`
- `--address`: a known address that was derived from this mnemonic. Used to verify correctness.
- `--coin`: which chain to derive addresses for. Determines the derivation path.
- `--positions`: optional comma-separated 1-indexed positions of unknown words. If omitted, inferred from `?` markers in the phrase.
- `--passphrase`: optional BIP-39 passphrase. If the user used a 25th word, this is needed to derive the correct addresses.
- `--no-gpu`: disable GPU acceleration.

The command output on success:
```
✓ RECOVERED mnemonic (verified against address bc1q...)
  mnemonic (terminal only): fortune balcony kiss bottom dream obey repair legal actress hurdle offer dry
  derived btc (BIP-84): bc1q...
  derived btc (BIP-44): 1...
```

### A2. Seed recovery engine

**File:** `src/seed-recover/engine.ts` (NEW directory `src/seed-recover/`)

```ts
import { validateMnemonic, mnemonicToSeedSync } from "bip39";

export interface SeedRecoverOptions {
  phrase: string[];          // partial phrase, "?" for unknowns
  knownAddress: string;      // address to verify against
  coin: string;              // btc, eth, cosmos, etc.
  positions?: number[];      // 1-indexed positions of unknowns (auto-detected if omitted)
  passphrase?: string;       // BIP-39 passphrase
  gpu?: boolean;
}

export interface SeedRecoverResult {
  found: boolean;
  mnemonic: string | null;
  candidatesTested: number;
  elapsedMs: number;
}
```

The engine:
1. Parse the phrase, identify unknown positions (from `?` markers or `--positions`).
2. Validate: if more than 4 unknown positions, reject immediately with a clear message ("too many unknowns — search space exceeds feasible bounds").
3. For each combination of BIP-39 wordlist words in the unknown positions:
   a. Assemble the candidate phrase.
   b. Call `validateMnemonic(candidate)` — this checks the BIP-39 checksum. ~99.6% of candidates fail here. This is the fast-path filter.
   c. For survivors: derive the seed via `mnemonicToSeedSync(candidate, passphrase)`.
   d. Derive addresses for the specified coin (see A3).
   e. Compare against `knownAddress`. If match → return found.
4. Report progress: `tested X / Y candidates, Z checksum-valid, elapsed T`

**Performance math:**
- 1 unknown: 2,048 candidates → ~8 checksum-valid → instant
- 2 unknowns: 4,194,304 candidates → ~16,384 checksum-valid → seconds
- 3 unknowns: 8,589,934,592 candidates → ~33,554,432 checksum-valid → needs parallelism + GPU

For 3 unknowns, the bottleneck is `mnemonicToSeedSync` which runs PBKDF2-HMAC-SHA512 with 2048 iterations. This IS GPU-acceleratable via hashcat mode 2500 or custom kernels, but the address-derivation step (BIP-32 HMAC-SHA512 chain) is not. For this sprint: parallelize with `worker_threads` (same pattern as the crack engine). GPU acceleration for seed recovery is a future optimization — note it in a TODO.

**Generator pattern:** Use the same async generator pattern as the candidate generator. Never materialize the full candidate list.

```ts
async function* generateSeedCandidates(
  phrase: string[],
  unknownPositions: number[],
  wordlist: string[]
): AsyncGenerator<string> {
  // For each combination of wordlist entries at the unknown positions,
  // yield the assembled phrase string.
  // Use recursive descent or iterative index tracking.
  // The BIP-39 checksum filter goes HERE (inside the generator) to avoid
  // yielding candidates that will never validate.
}
```

### A3. Address derivation module

**File:** `src/seed-recover/derive.ts` (NEW)

This module derives addresses from a BIP-39 seed for supported coins. It uses existing dependencies: `bitcoinjs-lib` for BTC, `ethers` for ETH, `@cosmjs/amino` + `@cosmjs/crypto` for Cosmos.

```ts
export interface DerivedAddress {
  path: string;       // e.g. "m/44'/0'/0'/0/0"
  address: string;    // the derived address
  format: string;     // "legacy", "segwit", "native-segwit", "taproot", etc.
}

/**
 * Derive the first N addresses for a coin from a BIP-39 seed.
 * Returns all standard derivation paths for that coin.
 */
export function deriveAddresses(
  seed: Buffer,
  coin: string,
  count?: number    // default 5 — check first 5 address indices
): DerivedAddress[]
```

Supported coins and their derivation paths:

| Coin | Paths | Library |
|------|-------|---------|
| `btc` | BIP-44 `m/44'/0'/0'/0/i`, BIP-49 `m/49'/0'/0'/0/i`, BIP-84 `m/84'/0'/0'/0/i` | `bitcoinjs-lib` |
| `eth` | BIP-44 `m/44'/60'/0'/0/i` | `ethers` HDNodeWallet |
| `cosmos` | BIP-44 `m/44'/118'/0'/0/i` | `@cosmjs/crypto` + `@cosmjs/amino` |

For BTC derivation, use `bitcoinjs-lib`'s BIP32 factory. You'll need `bip32` and `tiny-secp256k1` as new dependencies:

```bash
npm install --save bip32 tiny-secp256k1
npm install --save-dev @types/tiny-secp256k1
```

For ETH, `ethers.HDNodeWallet.fromSeed(seed).derivePath(path).address`.

For Cosmos, the existing `@cosmjs/crypto` Slip10 + `@cosmjs/amino` Bech32 pattern is already used in the Keplr plugin — reuse that exact pattern.

**Address comparison:** normalize before comparing. BTC addresses are case-sensitive. ETH addresses should be compared lowercase (checksum encoding varies). Cosmos addresses are lowercase bech32.

### A4. Tests

**File:** `tests/unit/seed-recover.test.ts` (NEW)

Test cases:
1. **1 missing word, BTC:** Use the Keplr oracle mnemonic `"fortune balcony kiss bottom dream obey repair legal actress hurdle offer dry"`. Remove word 2 (`balcony`), set `address` to the cosmos address derived from the full mnemonic (you have this in the Keplr test fixtures). Verify recovery succeeds and returns the correct mnemonic.

2. **1 missing word, ETH:** Generate a known ETH mnemonic + address pair in a test fixture. Remove one word. Verify recovery.

3. **Invalid checksum rejection:** Verify that the generator skips >99% of candidates via checksum.

4. **Too many unknowns:** Verify that >4 unknowns rejects with a clear error.

5. **Wrong address → not found:** Verify that a valid mnemonic with a non-matching address correctly reports not-found.

---

## DELIVERABLE B: BIP-39 Passphrase (25th Word) Recovery

### Context

User has a correct mnemonic but forgot the BIP-39 passphrase they added. The mnemonic is correct (addresses without a passphrase are empty), so the passphrase is what's being cracked. This is essentially password cracking against `PBKDF2-HMAC-SHA512(mnemonic, "mnemonic" + passphrase, 2048, 64)`.

### B1. New CLI command: `recover passphrase-crack`

**File:** `src/cli/commands/passphrase-crack.ts` (NEW)

Register in `src/cli/index.ts`.

```
recover passphrase-crack \
  --mnemonic "word1 word2 ... word12" \
  --address <known-address> \
  --coin <btc|eth|cosmos|...> \
  --profile <profile.json> \
  [--no-gpu]
```

This reuses the existing password profile + candidate generator infrastructure. The candidate generator produces passphrase guesses (they're passwords — same mutation rules apply). For each candidate passphrase:
1. `mnemonicToSeedSync(mnemonic, candidate)` — PBKDF2-HMAC-SHA512, 2048 iterations
2. Derive addresses for the coin
3. Compare against `knownAddress`

### B2. Engine integration

**File:** `src/seed-recover/passphrase-engine.ts` (NEW)

```ts
export interface PassphraseCrackOptions {
  mnemonic: string;
  knownAddress: string;
  coin: string;
  profileFile: string;
  gpu?: boolean;
}

export interface PassphraseCrackResult {
  found: boolean;
  passphrase: string | null;
  candidatesTested: number;
  elapsedMs: number;
  throughput: number;
}
```

The engine:
1. Validate the mnemonic (must be valid BIP-39).
2. Load the password profile.
3. Generate candidates using the existing `generateCandidates()` from `src/candidates/generator.ts`.
4. For each candidate, run `mnemonicToSeedSync(mnemonic, candidate)` → derive addresses → compare.
5. Use `worker_threads` parallelism (same pattern as crack engine).

**Key insight:** This KDF (PBKDF2-HMAC-SHA512, 2048 iterations) is MUCH faster than MetaMask's 600K iterations. CPU throughput should be ~500–1000 candidates/second. The existing candidate generator + mutation engine applies directly — no changes needed to the candidate pipeline.

### B3. Tests

**File:** `tests/unit/passphrase-crack.test.ts` (NEW)

1. Known mnemonic + known passphrase + derived address → found
2. Known mnemonic + wrong passphrase candidates → not found
3. Invalid mnemonic → rejects with clear error

---

## DELIVERABLE C: Derivation Path Scanner

### Context

User has a valid mnemonic (and optional passphrase) but their wallet shows zero balance because they restored into a wallet that uses a different derivation path than the original. This module derives addresses across ALL standard paths and reports which ones have been used.

**This is a pure utility — no cracking, no network calls.** It derives addresses locally and prints them. The user then checks them against a block explorer manually (the tool stays offline).

### C1. New CLI command: `recover path-scan`

**File:** `src/cli/commands/path-scan.ts` (NEW)

Register in `src/cli/index.ts`.

```
recover path-scan \
  --mnemonic "word1 ... word12" \
  [--passphrase <bip39pass>] \
  [--coin <btc|eth|cosmos|all>]  # default: all
  [--depth 5]                     # address indices to derive per path (default 5)
```

Output:
```
Derivation paths for mnemonic (first 5 addresses each):

BTC — BIP-44 (Legacy, 1...)
  m/44'/0'/0'/0/0  →  1BvBMSEYstWetqTFn5Au4m4GFg7xJaNVN2
  m/44'/0'/0'/0/1  →  1J7mdg5rbQyUHENYdx39WVWK7fsLpEoXZy
  ...

BTC — BIP-84 (Native SegWit, bc1q...)
  m/84'/0'/0'/0/0  →  bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4
  ...

ETH — BIP-44
  m/44'/60'/0'/0/0  →  0x71C7656EC7ab88b098defB751B7401B5f6d8976F
  ...

Cosmos — BIP-44
  m/44'/118'/0'/0/0  →  cosmos1...
  ...
```

### C2. Implementation

**File:** `src/seed-recover/path-scanner.ts` (NEW)

Reuse `deriveAddresses()` from A3, but expanded to cover ALL known paths:

```ts
const ALL_PATHS: { coin: string; name: string; paths: string[] }[] = [
  { coin: "btc", name: "BIP-44 Legacy", paths: ["m/44'/0'/0'/0"] },
  { coin: "btc", name: "BIP-49 Nested SegWit", paths: ["m/49'/0'/0'/0"] },
  { coin: "btc", name: "BIP-84 Native SegWit", paths: ["m/84'/0'/0'/0"] },
  { coin: "btc", name: "BIP-86 Taproot", paths: ["m/86'/0'/0'/0"] },
  { coin: "eth", name: "BIP-44 Ethereum", paths: ["m/44'/60'/0'/0"] },
  { coin: "eth", name: "Ledger Live", paths: ["m/44'/60'/0'"] },        // Ledger uses m/44'/60'/i'/0/0
  { coin: "cosmos", name: "BIP-44 Cosmos", paths: ["m/44'/118'/0'/0"] },
  { coin: "atom", name: "BIP-44 Cosmos (alt)", paths: ["m/44'/118'/0'/0"] },
  { coin: "sol", name: "BIP-44 Solana", paths: ["m/44'/501'/0'"] },      // Solana uses m/44'/501'/i'
  { coin: "sol", name: "BIP-44 Solana (Phantom)", paths: ["m/44'/501'/0'/0'"] },
];
```

For Solana derivation: use `ed25519` from `@noble/ed25519` or the existing `@cosmjs/crypto` Slip10 (which supports ed25519). If Solana requires a new dependency, add `@solana/web3.js` or `@noble/ed25519`. **Check if the existing deps can handle it first** — `@cosmjs/crypto` has `Slip10.derivePath` which works for ed25519 curves. If a new dep is needed and it's heavy (>5MB), skip Solana and add a TODO.

### C3. Tests

**File:** `tests/unit/path-scanner.test.ts` (NEW)

1. Known mnemonic → verify BTC BIP-84 address matches expected
2. Known mnemonic → verify ETH address matches expected
3. Known mnemonic → verify Cosmos address matches expected (use the Keplr oracle mnemonic)
4. `--coin btc` only scans BTC paths

---

## DELIVERABLE D: Brain Wallet Recovery

### Context

A brain wallet key is `SHA256(passphrase)` interpreted directly as a secp256k1 private key. No KDF, no salt, no iterations. The existing candidate generator feeds passphrases; this module just runs `SHA256 → privkey → address → compare`.

### D1. New CLI command: `recover brain-crack`

**File:** `src/cli/commands/brain-crack.ts` (NEW)

Register in `src/cli/index.ts`.

```
recover brain-crack \
  --address <known-address> \
  --coin <btc|eth> \
  --profile <profile.json> \
  [--no-gpu]
```

### D2. Brain wallet engine

**File:** `src/brain-wallet/engine.ts` (NEW directory `src/brain-wallet/`)

```ts
import { createHash } from "node:crypto";

export function brainWalletKey(passphrase: string): Buffer {
  return createHash("sha256").update(passphrase, "utf8").digest();
}
```

The engine:
1. Load the password profile.
2. Generate candidates from the existing candidate generator.
3. For each candidate: `SHA256(candidate)` → interpret as 32-byte private key → derive address → compare.
4. For BTC: use `bitcoinjs-lib` ECPair to derive compressed and uncompressed public keys, then P2PKH, P2SH-P2WPKH, P2WPKH addresses. Brain wallets are old, so check ALL address formats.
5. For ETH: use `ethers` SigningKey → address.

**GPU acceleration:** hashcat does not have a dedicated brain-wallet mode, but the KDF is literally just SHA256. Mode 1400 is raw SHA256 — but that only tests the hash, not the address derivation. For this sprint, keep it CPU-only. The SHA256 step is negligible; the bottleneck is secp256k1 point multiplication for address derivation. Add a TODO for GPU acceleration via a custom pipeline.

**Performance:** secp256k1 point multiplication is ~10,000/sec on a single core. With 16 worker_threads on the Ryzen 9 9950X, expect ~100,000–150,000 candidates/sec. This is fast enough for profiled recovery.

### D3. Tests

**File:** `tests/unit/brain-wallet.test.ts` (NEW)

1. Known brain wallet: passphrase `"correct horse battery staple"` → known BTC address `1JwSSubhmg6iPtRjtyqhUYYH7bZg3Lfy1T` (this is a well-known example, verify the address is correct before hardcoding).
2. Profile-driven recovery: create a test profile that includes the passphrase as a token, run the engine, verify it finds the address.
3. ETH brain wallet: SHA256 → ETH address derivation.

---

## DELIVERABLE E: Forensic Mnemonic & Key Carving

### Context

Extend the existing `src/forensics/carver.ts` to scan for plaintext BIP-39 mnemonics and raw private key material in disk images, swap partitions, memory dumps, and arbitrary files. Currently the carver only looks for structured wallet files (JSON, BerkeleyDB, SQLite). This adds plaintext secret scanning.

### E1. BIP-39 mnemonic scanner

**File:** `src/forensics/mnemonic-scanner.ts` (NEW)

```ts
import { wordlists } from "bip39";

const BIP39_WORDS = new Set(wordlists.english);

export interface MnemonicHit {
  offset: number;
  phrase: string;
  wordCount: number;
  checksumValid: boolean;
}

/**
 * Scan a buffer for sequences of 12 or 24 consecutive BIP-39 English words.
 * Returns all hits with their byte offsets and checksum validity.
 */
export function scanForMnemonics(buf: Buffer): MnemonicHit[]
```

The algorithm:
1. Convert the buffer to a string (UTF-8, replace invalid bytes).
2. Tokenize into words (split on whitespace, newlines, null bytes, common delimiters).
3. Sliding window: for each position, check if the next 12 (or 24) consecutive tokens are all in the BIP-39 English wordlist.
4. For each hit, validate the checksum via `validateMnemonic()`.
5. Dedup overlapping hits (a 24-word mnemonic contains two potential 12-word windows).

**Performance concern:** The BIP-39 English wordlist has 2048 entries. A `Set.has()` lookup is O(1). The scanning is linear in the buffer size. For a 1GB swap file, this takes seconds — no optimization needed.

### E2. Raw private key scanner

**File:** `src/forensics/key-scanner.ts` (NEW)

```ts
export interface KeyHit {
  offset: number;
  format: "wif" | "hex" | "hex-prefixed";
  key: string;        // the key representation (hex or WIF)
  valid: boolean;      // whether it's a valid secp256k1 private key
}

/**
 * Scan a buffer for potential raw private keys:
 * - WIF format: Base58Check starting with '5', 'K', or 'L' (51 or 52 chars)
 * - Hex format: 64 consecutive hex characters that fall in the secp256k1 valid range
 */
export function scanForPrivateKeys(buf: Buffer): KeyHit[]
```

For WIF detection:
1. Find sequences of Base58 characters (alphanumeric minus 0, O, l, I) that are 51 or 52 chars long.
2. Starting with `5` (uncompressed), `K` or `L` (compressed).
3. Validate Base58Check checksum.
4. Verify the decoded 32-byte value is in the secp256k1 valid range (1 to n-1 where n is the curve order).

For hex detection:
1. Find sequences of exactly 64 hex characters.
2. Verify the value is in the secp256k1 valid range.
3. CAUTION: 64 hex chars are common in many contexts (SHA-256 hashes, etc.). This scanner will have high false-positive rate. Mark each hit with `valid: boolean` based on the secp256k1 range check, and let the caller (the forensics command) filter.

### E3. Integration into the forensics carver

**File:** `src/forensics/carver.ts` (MODIFY)

Add a new scanning pass AFTER the existing wallet-fragment scanning:

```ts
import { scanForMnemonics } from "./mnemonic-scanner.js";
import { scanForPrivateKeys } from "./key-scanner.js";
```

In `carveWalletsFromImage()`, after the existing text/binary signature scans, add:

```ts
// -- Plaintext mnemonic scanning --
const mnemonics = scanForMnemonics(buf);
for (const hit of mnemonics) {
  // Write each mnemonic hit to a separate file in outputDir
  // filename: mnemonic-<offset>-<wordcount>w.txt
  // Content: the mnemonic phrase (checksum status in the filename or metadata)
}

// -- Raw key scanning --
const keys = scanForPrivateKeys(buf);
for (const hit of keys.filter(k => k.valid)) {
  // Write each valid key hit to a separate file
  // filename: privkey-<offset>-<format>.txt
}
```

Update the `CarveResult` interface to include mnemonic and key hits alongside wallet fragment candidates.

**SECURITY:** The mnemonic/key files written to the output directory contain SECRETS. The existing `carveWalletsFromImage` writes to a user-specified directory. Add a warning in the terminal output: `"⚠ Output directory contains recovered secrets — secure or wipe after use"`.

### E4. Tests

**File:** `tests/unit/forensic-scanner.test.ts` (NEW)

1. **Mnemonic in plaintext:** Create a buffer containing `"some garbage fortune balcony kiss bottom dream obey repair legal actress hurdle offer dry more garbage"`. Verify the scanner finds the 12-word mnemonic at the correct offset with `checksumValid: true`.

2. **Mnemonic with null-byte separators:** Same mnemonic but with `\0` between words (common in memory dumps). Verify detection.

3. **24-word mnemonic:** Test with a known 24-word BIP-39 mnemonic.

4. **Invalid checksum:** A sequence of 12 BIP-39 words that does NOT pass checksum validation. Verify `checksumValid: false`.

5. **WIF key detection:** Embed a known WIF private key in a buffer. Verify detection and validity.

6. **Hex key detection:** Embed a known 64-char hex private key. Verify detection.

7. **False positive filtering:** Embed a SHA-256 hash (64 hex chars that is NOT in secp256k1 range). Verify `valid: false`.

---

## CLI Registration

After all deliverables, `src/cli/index.ts` should have these new registrations:

```ts
import { registerSeedRecover } from "./commands/seed-recover.js";
import { registerPassphraseCrack } from "./commands/passphrase-crack.js";
import { registerPathScan } from "./commands/path-scan.js";
import { registerBrainCrack } from "./commands/brain-crack.js";

// Inside buildProgram():
registerSeedRecover(program);
registerPassphraseCrack(program);
registerPathScan(program);
registerBrainCrack(program);
```

The forensics command already exists — the carver enhancements (E3) are integrated into the existing `recover forensics` command.

---

## New Dependencies

```bash
npm install --save bip32 tiny-secp256k1
npm install --save-dev @types/tiny-secp256k1
```

These are needed for BIP-32 HD key derivation (used by A3, B2, C2, D2). The `bip32` package provides the HD wallet derivation; `tiny-secp256k1` is its secp256k1 backend.

If `tiny-secp256k1` has native compilation issues, fall back to `@noble/secp256k1` (pure JS, no native deps). Check which one `bitcoinjs-lib` already pulls in — if it's already in the dependency tree, use that one.

**Do NOT add `@solana/web3.js`** unless it's under 5MB. If Solana derivation requires it and it's too heavy, skip Solana paths in C2 and add a TODO.

---

## Files Changed Checklist

| File | Action | Deliverable |
|------|--------|-------------|
| `src/cli/index.ts` | MODIFY — register 4 new commands | A, B, C, D |
| `src/cli/commands/seed-recover.ts` | NEW | A |
| `src/cli/commands/passphrase-crack.ts` | NEW | B |
| `src/cli/commands/path-scan.ts` | NEW | C |
| `src/cli/commands/brain-crack.ts` | NEW | D |
| `src/seed-recover/engine.ts` | NEW | A |
| `src/seed-recover/derive.ts` | NEW | A, B, C |
| `src/seed-recover/passphrase-engine.ts` | NEW | B |
| `src/seed-recover/path-scanner.ts` | NEW | C |
| `src/brain-wallet/engine.ts` | NEW | D |
| `src/forensics/mnemonic-scanner.ts` | NEW | E |
| `src/forensics/key-scanner.ts` | NEW | E |
| `src/forensics/carver.ts` | MODIFY — add mnemonic/key scanning pass | E |
| `tests/unit/seed-recover.test.ts` | NEW | A |
| `tests/unit/passphrase-crack.test.ts` | NEW | B |
| `tests/unit/path-scanner.test.ts` | NEW | C |
| `tests/unit/brain-wallet.test.ts` | NEW | D |
| `tests/unit/forensic-scanner.test.ts` | NEW | E |
| `package.json` | MODIFY — add bip32, tiny-secp256k1 | A |

---

## Constraints

1. **OFFLINE ONLY.** No network calls. No blockchain API queries. No DNS lookups. Every module is pure local crypto + file I/O. The offline guarantee is a core product promise — violating it is a P0 bug.

2. **No secrets in logs.** Recovered mnemonics, private keys, and passphrases go to the terminal only via `logger.reportSecret()`. Never to log files, never to checkpoint files, never to report files (the report uses AES-256-GCM encryption for secrets).

3. **Existing tests must not regress.** The 3 pre-existing failures (Keplr oracle + better-sqlite3) are sanctioned. If your changes cause ANY new test failure, fix it before proceeding.

4. **Worker thread pattern.** For CPU-parallel workloads (A2, B2, D2), follow the EXACT pattern in `src/crack/engine.ts`: guarded worker pool that degrades to in-process verification on any worker error. Parallelism never sacrifices correctness.

5. **Generator pattern.** Candidate generators MUST be async generators. Never materialize billions of candidates in memory.

6. **Commit per deliverable.** One commit per deliverable (A, B, C, D, E) with a descriptive message. Research findings (R) can be committed as a markdown file if they add new deliverables.

7. **npm install once.** Run `npm install` after adding dependencies (before A's tests). Do not run it again unless you add more deps.

---

## Test Expectations

After all deliverables, `npm test` should show:
- All new tests passing
- Same 3 pre-existing failures (Keplr oracle + better-sqlite3)
- 0 new failures
- Total test count: ~235+ (currently 220)
