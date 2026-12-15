# Engineering Blueprint: reflexion-recover v1.1

**Target executor:** Lumina (Qwen4 35B)
**Project root:** `/home/shax/Projects/tools/crypto-recovery/`
**Branch:** create `feature/gpu-and-candidates` from current HEAD

Two deliverables: (A) GPU-accelerated cracking via hashcat, (B) improved candidate generation.
Build A first, then B. Run `npm test` after each file change and do not proceed if tests regress.

---

## DELIVERABLE A: GPU-Accelerated Cracking

### A1. Fix the hashcat bridge environment

**File:** `src/crack/hashcat-bridge.ts`

**Problem:** hashcat falls back to OpenCL because it cannot find `libnvrtc.so`. The CUDA 13
runtime libraries live at `/home/shax/Apps/cuda13-compat/lib64/`. The bridge must inject
this into `LD_LIBRARY_PATH` when spawning hashcat.

**Change the `runWithTimeout` function** (around line 100). Currently it spawns like this:

```ts
proc = spawn(cmd, args, {
  stdio: ["ignore", "pipe", "pipe"],
  windowsHide: true,
});
```

Change it to:

```ts
const env = { ...process.env };
const cudaLib = "/home/shax/Apps/cuda13-compat/lib64";
env.LD_LIBRARY_PATH = env.LD_LIBRARY_PATH
  ? `${cudaLib}:${env.LD_LIBRARY_PATH}`
  : cudaLib;

proc = spawn(cmd, args, {
  stdio: ["ignore", "pipe", "pipe"],
  env,
  windowsHide: true,
});
```

Also apply the same `env` to the `spawnSync` calls in `isHashcatAvailable()`. There are two
`spawnSync` calls — the `hashcat --version` one and the `which hashcat` fallback. Add the same
env override to the first one:

```ts
const r = spawnSync("hashcat", ["--version"], {
  timeout: 5000,
  stdio: "ignore",
  windowsHide: true,
  env,
});
```

Where `env` is built the same way (extract the env-building into a module-level helper):

```ts
function hashcatEnv(): NodeJS.ProcessEnv {
  const env = { ...process.env };
  const cudaLib = "/home/shax/Apps/cuda13-compat/lib64";
  env.LD_LIBRARY_PATH = env.LD_LIBRARY_PATH
    ? `${cudaLib}:${env.LD_LIBRARY_PATH}`
    : cudaLib;
  return env;
}
```

Place `hashcatEnv()` near the top of the file, after the imports.

### A2. Add per-wallet hash-line formatters

**File:** `src/crack/hashcat-bridge.ts`

The current `runHashcat()` passes `salt.toString("hex")` as the hash input. This is wrong for
every mode — hashcat needs mode-specific formatted hash lines.

Add these formatter functions ABOVE `runHashcat()`:

#### Mode 10900 — PBKDF2-HMAC-SHA256 (Keplr, MetaMask generic)

Format: `sha256:<iterations>:<base64_salt>:<base64_hash>`

```ts
/**
 * Format a PBKDF2-HMAC-SHA256 hash line for hashcat mode 10900.
 * The "hash" here is the MAC or verification vector the wallet stores.
 *
 * @param iterations  PBKDF2 iteration count (e.g. 4000 for Keplr, 600000 for MetaMask)
 * @param salt        the PBKDF2 salt bytes
 * @param hash        the stored MAC / verification hash bytes
 */
export function formatPbkdf2Sha256(iterations: number, salt: Buffer, hash: Buffer): string {
  return `sha256:${iterations}:${salt.toString("base64")}:${hash.toString("base64")}`;
}
```

#### Mode 15600 — Ethereum Wallet PBKDF2

Format: `$ethereum$p*<iterations>*<hex_salt>*<hex_ciphertext>*<hex_mac>`

```ts
/**
 * Format an Ethereum/MetaMask wallet hash line for hashcat mode 15600.
 *
 * @param iterations  PBKDF2 iteration count
 * @param salt        the PBKDF2 salt bytes
 * @param cipher      the AES-GCM ciphertext bytes (must be 32 bytes = 64 hex chars)
 * @param mac         the GCM auth tag bytes (16 bytes = 32 hex chars)
 */
export function formatEthereumPbkdf2(
  iterations: number,
  salt: Buffer,
  cipher: Buffer,
  mac: Buffer
): string {
  return `$ethereum$p*${iterations}*${salt.toString("hex")}*${cipher.toString("hex")}*${mac.toString("hex")}`;
}
```

#### Mode 11300 — Bitcoin Core wallet.dat

Format: `$bitcoin$<len1>$<hex_cry_master>$<len2>$<hex_cry_salt>$<iterations>$<len3>$<hex_pub_key>$<len4>$<hex_cry_salt2>`

This format is complex. The fields come from the `mkey` and optionally a `ckey` record.

```ts
/**
 * Format a Bitcoin Core wallet.dat hash line for hashcat mode 11300.
 *
 * The format is documented in hashcat's module_11300.c. The fields are:
 *   $bitcoin$<cry_master_len>$<cry_master_hex>$<cry_salt_len>$<cry_salt_hex>
 *   $<cry_rounds>$<ckey_len>$<ckey_hex>$<public_key_len>$<public_key_hex>
 *
 * @param encryptionKey   the encrypted master key bytes (strEncryptionKey)
 * @param encryptionSalt  the encryption salt bytes (strEncryptionSalt)
 * @param iterations      the PBKDF2 iteration count (nDeriveIterations)
 * @param ckey            an encrypted ckey ciphertext (for verification)
 * @param publicKey       the corresponding public key (for verification)
 */
export function formatBitcoinCore(
  encryptionKey: Buffer,
  encryptionSalt: Buffer,
  iterations: number,
  ckey: Buffer,
  publicKey: Buffer
): string {
  const ek = encryptionKey.toString("hex");
  const es = encryptionSalt.toString("hex");
  const ck = ckey.toString("hex");
  const pk = publicKey.toString("hex");
  return `$bitcoin$${ek.length}$${ek}$${es.length}$${es}$${iterations}$${ck.length}$${ck}$${pk.length}$${pk}`;
}
```

#### Mode 16600 — Electrum Wallet

Format: `$electrum$<salt_type>*<hex_salt_or_data>*<hex_mac_or_data>`

For the modern scheme (Salt-Type 1):

```ts
/**
 * Format an Electrum wallet hash line for hashcat mode 16600 (Salt-Type 1, modern).
 *
 * @param salt    the PBKDF2 salt (hex-encoded in the hash line)
 * @param mac     the stored HMAC-SHA256 mac (hex-encoded in the hash line)
 */
export function formatElectrum(salt: Buffer, mac: Buffer): string {
  return `$electrum$1*${salt.toString("hex")}*${mac.toString("hex")}`;
}
```

#### Mode 8900 — scrypt (BIP-38)

Format: `SCRYPT:<N>:<r>:<p>:<base64_salt>:<base64_hash>`

BIP-38 doesn't have a direct "hash" to compare — verification requires AES+addresshash.
Mode 8900 is raw scrypt only. For BIP-38, the bridge acts as a **pre-filter**: hashcat tests
whether scrypt(password, salt) produces a candidate key, then the plugin's `verifyBip38()`
does the full AES+addresshash check on any match.

```ts
/**
 * Format a raw scrypt hash line for hashcat mode 8900.
 * Used as a pre-filter for BIP-38: hashcat tests scrypt derivation speed,
 * and matches must be re-verified by the plugin's full AES+addresshash check.
 *
 * @param N      scrypt cost parameter
 * @param r      scrypt block size
 * @param p      scrypt parallelization
 * @param salt   the scrypt salt (addresshash for BIP-38)
 * @param hash   the first 32 bytes of the expected scrypt output (derivedhalf2)
 */
export function formatScrypt(
  N: number,
  r: number,
  p: number,
  salt: Buffer,
  hash: Buffer
): string {
  return `SCRYPT:${N}:${r}:${p}:${salt.toString("base64")}:${hash.toString("base64")}`;
}
```

### A3. Add `extractHashLine()` to each wallet plugin

Each plugin needs to export a function that extracts the hashcat-formatted hash line from
its `WalletParams`. This keeps hash formatting in the plugin (which knows its own fields)
and out of the engine.

**Add to `WalletPlugin` interface** in `src/types/wallet.ts`:

```ts
/**
 * Extract a hashcat-formatted hash line from the wallet parameters.
 * Returns null if this wallet type has no hashcat mode or the params
 * are insufficient for GPU offload.
 */
hashcatLine?(params: WalletParams): { mode: number; line: string } | null;
```

This is an optional method (the `?`). Plugins that support GPU offload implement it;
those that don't, don't.

**Implement in each plugin:**

**`src/plugins/keplr/plugin.ts`** — add method to `KeplrPlugin`:

```ts
hashcatLine(params: WalletParams): { mode: number; line: string } | null {
  const vault = readVault(params);
  // Keplr uses PBKDF2-HMAC-SHA256, 4000 iterations.
  // The verification vector is the userPasswordMac.
  return {
    mode: 10900,
    line: formatPbkdf2Sha256(
      KEPLR_PBKDF2_ITERATIONS,
      vault.userPasswordSalt,
      vault.userPasswordMac
    ),
  };
}
```

Add at top of file: `import { formatPbkdf2Sha256 } from "../../crack/hashcat-bridge.js";`
Add: `import { KEPLR_PBKDF2_ITERATIONS } from "./kdf.js";` (already imported if `verifyMac` is).

**`src/plugins/metamask/plugin.ts`** — add method to `MetaMaskPlugin`:

```ts
hashcatLine(params: WalletParams): { mode: number; line: string } | null {
  const p = readCrypto(params);
  return {
    mode: 15600,
    line: formatEthereumPbkdf2(p.iterations, p.salt, p.cipher, p.mac),
  };
}
```

Add import: `import { formatEthereumPbkdf2 } from "../../crack/hashcat-bridge.js";`

**`src/plugins/electrum/plugin.ts`** — add method:

```ts
hashcatLine(params: WalletParams): { mode: number; line: string } | null {
  const p = readCrypto(params);
  if (!p) return null;
  return {
    mode: 16600,
    line: formatElectrum(p.salt, p.mac),
  };
}
```

**`src/plugins/bitcoin-core/plugin.ts`** — add method. This one is more complex because
it needs both an mkey and a ckey. If no ckey is available, return null (CPU-only fallback).

**`src/plugins/bip38/plugin.ts`** — return `null` for now. BIP-38's hashcat mode (8900)
is raw scrypt and needs the full AES+addresshash re-verification, making it a pre-filter
only. Flag this with a TODO comment: `// TODO: implement scrypt pre-filter with mode 8900`.

### A4. Wire GPU into the crack engine

**File:** `src/crack/engine.ts`

The engine currently uses `verifyBatch()` (CPU) or the `WorkerPool` (CPU threads). Add a
GPU path that runs BEFORE the CPU loop when hashcat is available.

**Add a new function** `gpuPreFilter()` near the top, after imports:

```ts
import { isHashcatAvailable, runHashcat } from "./hashcat-bridge.js";

/**
 * Attempt GPU-accelerated cracking via hashcat. Returns the found password
 * or null (hashcat unavailable, no hashcatLine, or no match).
 *
 * This runs the ENTIRE candidate list through hashcat in one shot (written
 * to a temp wordlist file). hashcat's GPU parallelism means this is faster
 * than feeding batches one at a time.
 */
async function gpuCrack(
  plugin: WalletPlugin,
  params: WalletParams,
  candidates: string[],
  timeoutMs: number = 300_000 // 5 minutes for a full run
): Promise<string | null> {
  if (!plugin.hashcatLine) return null;
  const hc = plugin.hashcatLine(params);
  if (!hc) return null;
  if (!isHashcatAvailable()) return null;

  const result = await runHashcat(hc.mode, Buffer.alloc(0), candidates, timeoutMs);
  return result;
}
```

**WAIT — `runHashcat` currently takes `(mode, salt, candidates, timeout)`.** You need to
refactor it to accept a pre-formatted hash line instead. Change the signature:

In `hashcat-bridge.ts`, change `runHashcat` signature from:

```ts
export async function runHashcat(
  mode: number,
  salt: Buffer,
  candidates: string[],
  timeoutMs: number = DEFAULT_TIMEOUT_MS
): Promise<string | null>
```

To:

```ts
export async function runHashcat(
  mode: number,
  hashLine: string,
  candidates: string[],
  timeoutMs: number = DEFAULT_TIMEOUT_MS
): Promise<string | null>
```

And update the invocation inside (around line 155) from:

```ts
const hashInput = salt.toString("hex");
const r = await runWithTimeout(
  "hashcat",
  ["-m", String(mode), "--quiet", "-a", "0", file, hashInput],
  timeoutMs
);
```

To:

```ts
// Write the hash line to a temp file (hashcat reads it as the hash target).
const hashFile = join(tmpdir(), `reflexion-hashcat-hash-${process.pid}-${Date.now()}.txt`);
writeFileSync(hashFile, hashLine + "\n", "utf8");

try {
  const r = await runWithTimeout(
    "hashcat",
    ["-m", String(mode), "--quiet", "--potfile-disable", "-a", "0", hashFile, file],
    timeoutMs
  );
  if (!r) return null;
  return parseCrack(r.stdout, candidates);
} finally {
  try { unlinkSync(hashFile); } catch { /* best-effort */ }
}
```

Note the argument order: hashcat takes `<hashfile> <wordlist>`, not the other way around.
`--potfile-disable` prevents hashcat from caching results across runs (we do our own
checkpoint management). `--quiet` suppresses banners.

**Integration into the crack engine main loop:**

In `crack()` in `engine.ts`, after step 4 (generator + resume-skip) and before step 5
(progress renderer), add a GPU fast-path attempt. The strategy is:

1. If hashcat is available AND the plugin has a `hashcatLine()`:
   a. Pull ALL remaining candidates from the generator into an array (up to `maxCandidates`).
   b. Write them to a wordlist.
   c. Run hashcat against the full list in one shot.
   d. If hashcat finds it, verify with `plugin.verify()` (never trust hashcat alone).
   e. If hashcat doesn't find it, fall through to CPU (the candidate list is exhausted).

2. If hashcat is NOT available, fall through to the existing CPU batch loop unchanged.

This is simpler than trying to interleave GPU and CPU. The candidate list for a targeted
recovery is typically <10M entries — it fits in memory and in a temp file.

**Code to add** after step 4 (`await skip(gen, alreadyTested);`):

```ts
// 4b. GPU fast-path: if hashcat is available, try the full candidate list at once.
if (plugin.hashcatLine && isHashcatAvailable()) {
  const hc = plugin.hashcatLine(params);
  if (hc) {
    // Materialize remaining candidates (targeted recovery = bounded list).
    const allCandidates: string[] = [];
    const gpuMax = cfg.maxCandidates - tested;
    for (let i = 0; i < gpuMax; i++) {
      const next = await gen.next();
      if (next.done) break;
      allCandidates.push(next.value);
    }

    if (allCandidates.length > 0) {
      renderer.update({
        candidatesTested: tested,
        nowMs: Date.now(),
        password: null,
      });

      const gpuResult = await runHashcat(
        hc.mode,
        hc.line,
        allCandidates,
        600_000 // 10 minute timeout for full GPU run
      );

      if (gpuResult) {
        // ALWAYS re-verify on CPU — never trust hashcat alone.
        const cpuVerify = plugin.verify(gpuResult, params);
        if (cpuVerify.found) {
          const elapsedMs = Date.now() - startMs;
          tested += allCandidates.length;
          writeCheckpoint(checkpointPath, {
            candidatesTested: tested,
            profileFile: cfg.profileFile,
            walletFile: cfg.walletFile,
            updatedAt: new Date().toISOString(),
            done: true,
          });
          renderer.finish(
            { candidatesTested: tested, nowMs: Date.now(), password: gpuResult },
            { found: true }
          );
          return {
            found: true,
            password: gpuResult,
            candidatesTested: tested,
            elapsedMs,
            throughput: tested / (elapsedMs / 1000),
          };
        }
      }

      // GPU didn't find it — generator is exhausted (we pulled everything).
      tested += allCandidates.length;
      const elapsedMs = Date.now() - startMs;
      writeCheckpoint(checkpointPath, {
        candidatesTested: tested,
        profileFile: cfg.profileFile,
        walletFile: cfg.walletFile,
        updatedAt: new Date().toISOString(),
        done: true,
      });
      renderer.finish(
        { candidatesTested: tested, nowMs: Date.now(), password: null },
        { found: false }
      );
      return {
        found: false,
        password: null,
        candidatesTested: tested,
        elapsedMs,
        throughput: tested / (elapsedMs / 1000),
      };
    }
  }
}

// 5. (existing code) Progress renderer + worker pool ...
```

### A5. Add `--gpu` / `--no-gpu` CLI flag

**File:** `src/cli/commands/crack.ts`

Add an option to the crack command:

```ts
.option("--no-gpu", "disable GPU acceleration (force CPU-only)")
```

Pass this through to `CrackOptions`. Add a `gpu: boolean` field to `CrackOptions` in
`src/types/candidate.ts` (default `true`). The engine checks `options.gpu !== false`
before attempting the GPU path.

### A6. Tests for GPU integration

**File:** `tests/unit/hashcat-bridge.test.ts`

Add tests for each hash-line formatter. These are pure string-formatting tests that
do NOT require hashcat to be installed:

```ts
describe("hash-line formatters", () => {
  it("formatPbkdf2Sha256 produces the sha256:iter:b64salt:b64hash format", () => {
    const salt = Buffer.from("test-salt");
    const hash = Buffer.from("test-hash-value-32bytes-padding!");
    const line = formatPbkdf2Sha256(4000, salt, hash);
    expect(line).toBe(`sha256:4000:${salt.toString("base64")}:${hash.toString("base64")}`);
  });

  it("formatEthereumPbkdf2 produces the $ethereum$p* format", () => {
    const salt = Buffer.alloc(32, 0xAA);
    const cipher = Buffer.alloc(32, 0xBB);
    const mac = Buffer.alloc(16, 0xCC);
    const line = formatEthereumPbkdf2(600000, salt, cipher, mac);
    expect(line).toMatch(/^\$ethereum\$p\*600000\*/);
    expect(line).toContain(salt.toString("hex"));
  });

  it("formatElectrum produces the $electrum$1* format", () => {
    const salt = Buffer.alloc(16, 0xDD);
    const mac = Buffer.alloc(32, 0xEE);
    const line = formatElectrum(salt, mac);
    expect(line).toMatch(/^\$electrum\$1\*/);
  });
});
```

Also add a test that `hashcatEnv()` includes the CUDA library path in `LD_LIBRARY_PATH`.

---

## DELIVERABLE B: Improved Candidate Generation

### B1. Date-pattern number generation

**File:** `src/candidates/mutations.ts`

**Problem:** The profile takes raw `appended_numbers` like `["2022"]`. But real people
use dates in specific formats. If a user says "created around 2022", the generator should
produce: `2022`, `22`, `0122`, `0222`, ..., `1222`, `2022!`, `012022`, `022022`, etc.

**Add a new exported function** after `compoundMutations`:

```ts
/**
 * Expand a set of year strings into all common date-format patterns.
 * E.g. "2022" → ["2022", "22", "0122", "0222", ..., "1222",
 *                 "012022", ..., "122022", "01222", ..., "12222"]
 */
export function expandYearPatterns(years: string[]): string[] {
  const out: string[] = [];
  for (const year of years) {
    if (!/^\d{4}$/.test(year)) {
      out.push(year);
      continue;
    }
    const y = year;             // "2022"
    const yy = year.slice(2);  // "22"
    out.push(y, yy);

    // MM + YYYY and MM + YY
    for (let m = 1; m <= 12; m++) {
      const mm = String(m).padStart(2, "0");
      out.push(mm + y);    // "012022"
      out.push(mm + yy);   // "0122"
    }

    // DD + MM + YYYY (just the 1st and 15th — don't explode the space)
    for (const dd of ["01", "15"]) {
      for (let m = 1; m <= 12; m++) {
        const mm = String(m).padStart(2, "0");
        out.push(dd + mm + y);   // "01012022"
        out.push(dd + mm + yy);  // "010122"
      }
    }
  }
  return dedupe(out);
}
```

**Wire it in:** In `src/intake/profile-builder.ts`, when building the `appended_numbers`
and `prepended_numbers` arrays, call `expandYearPatterns()` on the raw `years` input
BEFORE merging into those arrays. Find where `years` from the interview are processed
and pipe them through this function.

Also in `src/candidates/generator.ts`, import and use this — OR just ensure the profile
builder expands years before the generator sees them (cleaner; the generator stays dumb).

### B2. Keyboard-proximity mutations

**File:** `src/candidates/mutations.ts`

**Problem:** Only 7 static keyboard walks exist. Missing: adjacent-key typo substitutions
that model the user typing the password wrong when they SET it.

**Add a keyboard adjacency map** (US QWERTY layout):

```ts
const ADJACENT_KEYS: Record<string, string[]> = {
  q: ["w", "a"],
  w: ["q", "e", "a", "s"],
  e: ["w", "r", "s", "d"],
  r: ["e", "t", "d", "f"],
  t: ["r", "y", "f", "g"],
  y: ["t", "u", "g", "h"],
  u: ["y", "i", "h", "j"],
  i: ["u", "o", "j", "k"],
  o: ["i", "p", "k", "l"],
  p: ["o", "l"],
  a: ["q", "w", "s", "z"],
  s: ["a", "w", "e", "d", "z", "x"],
  d: ["s", "e", "r", "f", "x", "c"],
  f: ["d", "r", "t", "g", "c", "v"],
  g: ["f", "t", "y", "h", "v", "b"],
  h: ["g", "y", "u", "j", "b", "n"],
  j: ["h", "u", "i", "k", "n", "m"],
  k: ["j", "i", "o", "l", "m"],
  l: ["k", "o", "p"],
  z: ["a", "s", "x"],
  x: ["z", "s", "d", "c"],
  c: ["x", "d", "f", "v"],
  v: ["c", "f", "g", "b"],
  b: ["v", "g", "h", "n"],
  n: ["b", "h", "j", "m"],
  m: ["n", "j", "k"],
};
```

**Add a new mutation rule** in `makeMutationRules`, as rule 11:

```ts
// 11. KeyboardProximity — substitute one character with an adjacent key.
//     Models a typo when the password was originally SET.
const keyboardProximity: MutationRule = {
  name: "keyboard_proximity",
  apply: (token) => {
    const out: string[] = [];
    const lower = token.toLowerCase();
    for (let i = 0; i < lower.length && out.length < 64; i++) {
      const ch = lower[i];
      const adj = ADJACENT_KEYS[ch ?? ""];
      if (!adj) continue;
      for (const replacement of adj) {
        const variant = token.slice(0, i) +
          (token[i] === token[i]?.toUpperCase() ? replacement.toUpperCase() : replacement) +
          token.slice(i + 1);
        out.push(variant);
      }
    }
    return out;
  },
};
```

Add `keyboardProximity` to the returned array. Place it AFTER `commonSuffix` (rule 9)
and BEFORE `charReplace` (rule 10). It should be low priority — tried after the more
likely leet/caps/number mutations.

### B3. Cross-token leet in compounds

**File:** `src/candidates/combinatorics.ts`

**Problem:** Currently, compounds are built from raw tokens, then leet is applied to the
whole joined string. Missing: compounds built from ALREADY-leet-substituted tokens.

Example: User tokens are `["Vegeta", "Bulma"]`. Current behavior:
- Build: `Vegeta_Bulma` → then leet whole thing → `V3g3ta_Bulma`, `Vegeta_Bu1ma`, etc.

Missing behavior:
- Leet each token independently: `V3g3ta`, `Bu1ma`
- Build from leet tokens: `V3g3ta_Bu1ma`, `V3g3ta_Bulma`, `Vegeta_Bu1ma`

The difference matters because people often leet-substitute individual words in their head
before joining. The whole-string leet misses combinations like `V3g3ta_Bulma` (where only
the first word is leeted).

**Change `twoTokenCompounds`:** After the existing loop that yields raw + whole-string-leet
compounds, add a second pass that pre-leets each token:

```ts
// Second pass: cross-token leet (pre-leet individual tokens, then join).
if (leetOn) {
  for (let i = 0; i < tokens.length; i++) {
    const a = tokens[i];
    if (a === undefined) continue;
    const aVariants = [a, ...leetVariants(a, leetMap).slice(0, 4)]; // cap per-token leet
    for (let j = 0; j < tokens.length; j++) {
      if (i === j) continue;
      const b = tokens[j];
      if (b === undefined) continue;
      const bVariants = [b, ...leetVariants(b, leetMap).slice(0, 4)];
      for (const av of aVariants) {
        for (const bv of bVariants) {
          if (av === a && bv === b) continue; // skip: already yielded in first pass
          for (const d of dels) {
            yield av + d + bv;
          }
        }
      }
    }
  }
}
```

This caps at 4 leet variants per token to prevent combinatorial explosion. With 2 tokens
× 5 variants each × N delimiters, the expansion is bounded.

**Do NOT add cross-token leet to `threeTokenCompounds`.** Three tokens × 5 variants each
= 125 combinations per delimiter — too many. Leave three-token compounds as-is.

### B4. Probability-ordered candidate scoring (OPTIONAL — do if time permits)

**File:** new file `src/candidates/scorer.ts`

This is the most complex improvement and is OPTIONAL. Only build it if B1-B3 are done
and all tests pass.

The idea: instead of yielding candidates in a fixed pipeline order (direct → known →
single → 2-compound → 3-compound), score each candidate by estimated probability and
yield highest-probability first. This improves early hit rate.

**Simple scoring heuristic** (do NOT use a neural model — keep it deterministic):

```ts
export function scoreCandiate(candidate: string, profile: PasswordProfile): number {
  let score = 0;

  // Exact known password → highest priority
  if (profile.tokens.known_passwords.includes(candidate)) score += 1000;

  // Direct guess → very high
  if (profile.direct_guesses.includes(candidate)) score += 900;

  // Contains a known name → medium
  for (const name of profile.tokens.names) {
    if (candidate.toLowerCase().includes(name.toLowerCase())) score += 50;
  }

  // Contains a known word → medium
  for (const word of profile.tokens.words) {
    if (candidate.toLowerCase().includes(word.toLowerCase())) score += 30;
  }

  // Shorter passwords are more common
  if (candidate.length <= 12) score += 20;
  if (candidate.length <= 8) score += 10;

  // Passes partial recall constraint → bonus (it's more likely)
  // (the generator already filters, but surviving the filter is a signal)
  score += 10;

  // Penalty for excessive length
  if (candidate.length > 20) score -= 20;

  return score;
}
```

Then in `generateCandidates`, instead of yielding immediately, buffer candidates into
a scored array, sort descending by score, and yield from the sorted array. Buffer in
chunks (e.g. 10,000 at a time) to stay lazy — do NOT materialize the entire list.

**This is the least important of the B deliverables. Skip it if you are unsure about
the implementation.** The GPU acceleration from deliverable A already makes the pipeline
fast enough that ordering within a <10M candidate list matters less.

---

## Build and test instructions

```bash
cd /home/shax/Projects/tools/crypto-recovery
git checkout -b feature/gpu-and-candidates

# After EACH file change:
npm test

# When done with all changes:
npm run build
npm test

# Manual GPU integration test (requires hashcat + GPU):
LD_LIBRARY_PATH=/home/shax/Apps/cuda13-compat/lib64:$LD_LIBRARY_PATH \
  node dist/index.js crack tests/fixtures/keplr/test-vault.json \
  tests/fixtures/candidates/test-profile.json --verbose
```

## Files changed (checklist)

- [ ] `src/crack/hashcat-bridge.ts` — CUDA env, hash formatters, refactored runHashcat
- [ ] `src/crack/engine.ts` — GPU fast-path before CPU loop
- [ ] `src/types/wallet.ts` — optional `hashcatLine?()` on WalletPlugin
- [ ] `src/types/candidate.ts` — `gpu: boolean` on CrackOptions
- [ ] `src/cli/commands/crack.ts` — `--no-gpu` flag
- [ ] `src/plugins/keplr/plugin.ts` — `hashcatLine()` implementation
- [ ] `src/plugins/metamask/plugin.ts` — `hashcatLine()` implementation
- [ ] `src/plugins/electrum/plugin.ts` — `hashcatLine()` implementation
- [ ] `src/plugins/bitcoin-core/plugin.ts` — `hashcatLine()` implementation
- [ ] `src/plugins/bip38/plugin.ts` — return null + TODO comment
- [ ] `src/candidates/mutations.ts` — `expandYearPatterns()`, `ADJACENT_KEYS`, keyboard rule
- [ ] `src/candidates/combinatorics.ts` — cross-token leet in `twoTokenCompounds`
- [ ] `src/intake/profile-builder.ts` — wire `expandYearPatterns()` into year processing
- [ ] `tests/unit/hashcat-bridge.test.ts` — hash-line formatter tests

## Existing test expectations (DO NOT BREAK)

The existing 184 passing tests MUST continue to pass. The 3 Keplr oracle failures
and 1 Bitcoin Core SQLite failure are pre-existing (missing fixtures on this machine)
and are acceptable.

Key test files to watch:
- `tests/unit/crack-engine.test.ts` — tests the CPU crack loop; must still work
- `tests/unit/candidates.test.ts` — tests candidate generation order; new mutations
  must not change the existing generation order for existing mutation types
- `tests/unit/mutations.test.ts` — tests individual mutation rules; new rules must
  not affect existing ones

## Measured benchmarks (for reference)

RTX PRO 6000 Blackwell, hashcat v6.2.6, CUDA 13.0:

| Mode | Name | Speed |
|------|------|-------|
| 10900 | PBKDF2-HMAC-SHA256 (999 iter) | 11,672 kH/s |
| 15600 | Ethereum Wallet PBKDF2 (1023 iter) | 11,188 kH/s |
| 11300 | Bitcoin Core wallet.dat (200K iter) | 48,917 H/s |
| 16600 | Electrum Wallet (Salt-Type 1-3) | 7,047 MH/s |
| 8900 | scrypt (N=16384) | 3,416 H/s |

## Constraints

- OFFLINE ONLY. No new network calls. hashcat is a local binary.
- Secrets are NEVER written to disk or logs. This applies to hashcat temp files too —
  they contain candidate passwords and must be deleted in `finally` blocks.
- Do not change the existing test fixture files.
- Do not add new npm dependencies. hashcat is a system binary, not an npm package.
- Run `npm test` after every file you modify. Do not batch changes.
