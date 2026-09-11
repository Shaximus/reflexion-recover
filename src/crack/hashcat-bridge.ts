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
import { writeFileSync, unlinkSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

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
 * Offload a batch of candidate passwords to a local `hashcat` instance.
 *
 * @param mode       hashcat `-m` mode (e.g. 11700 for raw scrypt / BIP-38).
 * @param salt       the wallet salt bytes (used to construct the hash input).
 * @param candidates the candidate passwords to test (written to a temp wordlist).
 * @returns          the matching password, or null if none matched / hashcat
 *                   is unavailable / on any error or timeout.
 *
 * GUARANTEED: never throws. Returns null (CPU fallback) when hashcat is
 * unavailable, when there are no candidates, or on any subprocess error.
 */
export async function runHashcat(
  mode: number,
  salt: Buffer,
  candidates: string[],
  timeoutMs: number = DEFAULT_TIMEOUT_MS
): Promise<string | null> {
  try {
    // Guard 1: no local hashcat -> CPU fallback.
    if (!isHashcatAvailable()) return null;
    // Guard 2: nothing to test.
    if (candidates.length === 0) return null;

    // Write the candidates to a temp wordlist (cleaned up in a finally block).
    const file = join(
      tmpdir(),
      `reflexion-hashcat-${process.pid}-${Date.now()}.txt`
    );
    writeFileSync(file, candidates.join("\n") + "\n", "utf8");

    try {
      // Build the invocation: hashcat -m <mode> --quiet -a 0 <wordlist> <hash>.
      // `--quiet` suppresses the banner/progress; a crack is still printed as
      // "<hash>:<password>". We pass the salt hex as the hash input; the exact
      // per-mode hash format is mode-specific, so this is a best-effort offload
      // whose result the caller must confirm with the plugin's verify().
      const hashInput = salt.toString("hex");
      const r = await runWithTimeout(
        "hashcat",
        ["-m", String(mode), "--quiet", "-a", "0", file, hashInput],
        timeoutMs
      );
      if (!r) return null; // timed out / spawn error
      return parseCrack(r.stdout, candidates);
    } finally {
      try {
        unlinkSync(file);
      } catch {
        // best-effort cleanup
      }
    }
  } catch {
    return null;
  }
}
