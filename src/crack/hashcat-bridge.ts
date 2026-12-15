// hashcat bridge — OFFLINE GPU offload for the expensive (scrypt-heavy)
// wallet formats.
//
// OFFLINE ONLY: this spawns a LOCAL `hashcat` binary via child_process. It
// NEVER makes any network call and NEVER throws — on any failure (hashcat
// absent, non-zero exit, timeout, parse error) it returns null, and the
// caller falls back to CPU verification.
//
// Documented modes:
//   -m 11300  Bitcoin / Litecoin wallet.dat (Bitcoin Core mkey)
//   -m 11700  raw scrypt  — the GPU fast-path for scrypt-heavy formats.
//               BIP-38's scrypt(N=16384) KDF is what this accelerates, but
//               11700 is RAW scrypt only: it does NOT perform the BIP-38
//               AES + addresshash check, so it is a pre-filter / speedup,
//               and a candidate it returns must still be confirmed by the
//               plugin's full verify().
//   -m 16600  Electrum Wallet (all schemes via Salt-Type 1-5)
//
// BIP-38 is inherently slow on CPU (scrypt N=16384, ~0.3-1s/attempt); that is
// exactly why the scrypt-heavy formats are offloaded here.

import { spawn, spawnSync } from "node:child_process";
import { writeFileSync, unlinkSync, mkdtempSync, rmdirSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { randomBytes } from "node:crypto";

export function hashcatEnv(): NodeJS.ProcessEnv {
  const env = { ...process.env };
  const cudaLib = "/home/shax/Apps/cuda13-compat/lib64";
  env.LD_LIBRARY_PATH = env.LD_LIBRARY_PATH
    ? `${cudaLib}:${env.LD_LIBRARY_PATH}`
    : cudaLib;
  return env;
}

/** hashcat `-m` modes this bridge is expected to support (documented above). */
export const HASHCAT_MODES = {
  /** Bitcoin / Litecoin wallet.dat (Bitcoin Core mkey). */
  bitcoin: 11300,
  /** Electrum Wallet (all schemes via Salt-Type 1-5). */
  electrum: 16600,
  /** raw scrypt — the scrypt-heavy GPU fast-path. */
  scrypt: 11700,
  /**
   * BIP-38 GPU fast-path. `-m 11700` is raw scrypt only (no AES + addresshash
   * check), so it approximates / pre-filters BIP-38; confirm with verify().
   */
  bip38: 11700,
} as const;

/** Hard cap on how long a single hashcat invocation may run before we kill it. */
const DEFAULT_TIMEOUT_MS = 30_000;

/**
 * Whether a local `hashcat` binary is available on PATH. Returns false (never
 * throws) if it is absent — the common case — so the engine falls back to CPU
 * verification. Safe to call repeatedly.
 */
export function isHashcatAvailable(): boolean {
  // Primary: run the binary itself. ENOENT / error -> not available.
  try {
    const r = spawnSync("hashcat", ["--version"], {
      timeout: 5000,
      stdio: "ignore",
      windowsHide: true,
      env: hashcatEnv(),
    });
    if (!r.error && r.status === 0) return true;
  } catch {
    // fall through to the `which` probe
  }
  // Fallback: `which hashcat` (honors the current PATH; ENOENT -> false).
  try {
    const w = spawnSync("which", ["hashcat"], { timeout: 3000, stdio: "ignore" });
    if (!w.error && w.status === 0) return true;
  } catch {
    // ignore
  }
  return false;
}

/** Run a command as a subprocess with a hard timeout; resolve (never reject). */
function runWithTimeout(
  cmd: string,
  args: string[],
  timeoutMs: number
): Promise<{ status: number | null; stdout: string; stderr: string } | null> {
  return new Promise((resolve) => {
    let proc;
    try {
      proc = spawn(cmd, args, {
        stdio: ["ignore", "pipe", "pipe"],
        env: hashcatEnv(),
        windowsHide: true,
      });
    } catch {
      resolve(null);
      return;
    }
    let stdout = "";
    let stderr = "";
    proc.stdout?.on("data", (d) => {
      stdout += d.toString();
    });
    proc.stderr?.on("data", (d) => {
      stderr += d.toString();
    });
    const timer = setTimeout(() => {
      try {
        proc.kill();
      } catch {
        // already gone
      }
    }, timeoutMs);
    proc.on("error", () => {
      clearTimeout(timer);
      resolve(null);
    });
    proc.on("close", (code) => {
      clearTimeout(timer);
      resolve({ status: code, stdout, stderr });
    });
  });
}

/** Parse hashcat stdout for a cracked password from the candidate set. */
function parseCrack(stdout: string, candidates: string[]): string | null {
  const lines = stdout.split(/\r?\n/);
  for (const line of lines) {
    // hashcat prints a crack as "<hash>:<password>".
    const idx = line.lastIndexOf(":");
    if (idx < 0) continue;
    const candidate = line.slice(idx + 1).trim();
    if (candidate && candidates.includes(candidate)) {
      return candidate;
    }
  }
  // Some modes print only the password; fall back to a candidate match.
  for (const line of lines) {
    const candidate = line.trim();
    if (candidate && candidates.includes(candidate)) {
      return candidate;
    }
  }
  return null;
}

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

/**
 * Format an Electrum wallet hash line for hashcat mode 16600 (Salt-Type 1, modern).
 *
 * @param salt    the PBKDF2 salt (hex-encoded in the hash line)
 * @param mac     the stored HMAC-SHA256 mac (hex-encoded in the hash line)
 */
export function formatElectrum(salt: Buffer, mac: Buffer): string {
  return `$electrum$1*${salt.toString("hex")}*${mac.toString("hex")}`;
}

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

/**
 * Offload a batch of candidate passwords to a local `hashcat` instance.
 *
 * @param mode       hashcat `-m` mode (e.g. 11700 for raw scrypt / BIP-38).
 * @param hashLine   the pre-formatted hash line (mode-specific; produced by a
 *                   plugin's hashcatLine() and the format* helpers above).
 * @param candidates the candidate passwords to test (written to a temp wordlist).
 * @returns          the matching password, or null if none matched / hashcat
 *                   is unavailable / on any error or timeout.
 *
 * GUARANTEED: never throws. Returns null (CPU fallback) when hashcat is
 * unavailable, when there are no candidates, or on any subprocess error.
 * A null result does NOT prove the password is absent from the list — the
 * caller must still verify candidates on the CPU path.
 */
export async function runHashcat(
  mode: number,
  hashLine: string,
  candidates: string[],
  timeoutMs: number = DEFAULT_TIMEOUT_MS
): Promise<string | null> {
  try {
    // Guard 1: no local hashcat -> CPU fallback.
    if (!isHashcatAvailable()) return null;
    // Guard 2: nothing to test.
    if (candidates.length === 0) return null;

    // Write the candidates to a temp wordlist and the hash line to a temp hash
    // file. The wordlist contains candidate passwords (secrets), so both files
    // are deleted in the finally block — secrets never persist on disk.
    const runDir = mkdtempSync(join(tmpdir(), "reflexion-"));
    const nonce = randomBytes(8).toString("hex");
    const file = join(runDir, `wordlist-${nonce}.txt`);
    const hashFile = join(runDir, `hash-${nonce}.txt`);
    writeFileSync(file, candidates.join("\n") + "\n", { mode: 0o600 });
    writeFileSync(hashFile, hashLine + "\n", { mode: 0o600 });

    try {
      // Build the invocation: hashcat -m <mode> --quiet --potfile-disable
      // -a 0 <hashfile> <wordlist>. `--quiet` suppresses the banner/progress;
      // a crack is still printed as "<hash>:<password>". `--potfile-disable`
      // stops hashcat caching results across runs (the engine owns its own
      // checkpoint management). Any result the caller gets must still be
      // confirmed with the plugin's verify().
      const r = await runWithTimeout(
        "hashcat",
        ["-m", String(mode), "--quiet", "--potfile-disable", "-a", "0", hashFile, file],
        timeoutMs
      );
      if (!r) return null; // timed out / spawn error
      return parseCrack(r.stdout, candidates);
    } finally {
      try { unlinkSync(file); } catch { /* best-effort */ }
      try { unlinkSync(hashFile); } catch { /* best-effort */ }
      try { rmdirSync(runDir); } catch { /* best-effort */ }
    }
  } catch {
    return null;
  }
}
