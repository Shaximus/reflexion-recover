// hashcat-bridge unit tests.
//
// The bridge is OFFLINE ONLY: it spawns a local `hashcat` binary and never
// touches the network. The suite is robust to whether hashcat is installed:
//   - isHashcatAvailable() must always return a boolean without throwing
//     (false is a valid result — hashcat is often not installed).
//   - runHashcat() must resolve to null (never throw, never hang) when hashcat
//     is unavailable; we force that deterministically by clearing PATH.
//   - runHashcat() must resolve quickly with no candidates (empty guard).
//
// A sentinel Promise.race ensures a hang would surface as a failure, so the
// bridge's timeout/guard is actually exercised.

import { describe, it, expect } from "vitest";
import {
  isHashcatAvailable,
  runHashcat,
  hashcatEnv,
  formatPbkdf2Sha256,
  formatEthereumPbkdf2,
  formatBitcoinCore,
  formatElectrum,
  formatScrypt,
  HASHCAT_MODES,
} from "../../src/crack/hashcat-bridge.js";

describe("hashcat bridge", () => {
  it("isHashcatAvailable() returns a boolean without throwing", () => {
    expect(() => isHashcatAvailable()).not.toThrow();
    expect(typeof isHashcatAvailable()).toBe("boolean");
  });

  it("runHashcat() resolves to null when hashcat is unavailable (no throw, no hang)", async () => {
    const origPath = process.env.PATH;
    // Force "unavailable": with an empty PATH, neither `hashcat` nor `which`
    // resolve, so isHashcatAvailable() -> false and runHashcat() -> null.
    process.env.PATH = "";
    try {
      expect(isHashcatAvailable()).toBe(false);

      const start = Date.now();
      const result = await Promise.race([
        runHashcat(11700, Buffer.from("00112233", "hex"), ["a", "b", "c"]),
        new Promise<string | null>((resolve) => {
          // If we hang past 10s, resolve the sentinel so the assertion fails.
          setTimeout(() => resolve("HANG"), 10_000);
        }),
      ]);
      const elapsed = Date.now() - start;

      expect(result).toBeNull();
      expect(elapsed).toBeLessThan(10_000);
    } finally {
      process.env.PATH = origPath;
    }
  });

  it("runHashcat() returns null immediately with no candidates (fast guard)", async () => {
    const start = Date.now();
    const result = await runHashcat(11700, Buffer.from("deadbeef", "hex"), []);
    expect(result).toBeNull();
    expect(Date.now() - start).toBeLessThan(3000);
  });

  it("runHashcat() never throws and resolves to null or a string", async () => {
    // Whatever the machine state, the guarded contract holds: a resolved value.
    const result = await runHashcat(11300, Buffer.from("cafe", "hex"), []);
    expect(result === null || typeof result === "string").toBe(true);
  });

  it("HASHCAT_MODES documents the expected modes", () => {
    expect(HASHCAT_MODES.bitcoin).toBe(11300);
    expect(HASHCAT_MODES.electrum).toBe(16600);
    expect(HASHCAT_MODES.scrypt).toBe(11700);
    expect(HASHCAT_MODES.bip38).toBe(11700);
  });
});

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

  it("formatBitcoinCore produces the $bitcoin$ format with hex-char length fields", () => {
    // Length fields are the DECIMAL LENGTHS OF THE HEX STRINGS, per hashcat's
    // module_11300.c (cry_master_buf_len must equal cry_master_len, etc.):
    // a 48-byte buffer hex-encodes to 96 chars -> "96" in the line.
    const encryptionKey = Buffer.alloc(48, 0xaa); // 96 hex chars
    const encryptionSalt = Buffer.alloc(8, 0xbb); // 16 hex chars
    const ckey = Buffer.alloc(48, 0xcc); // 96 hex chars
    const publicKey = Buffer.alloc(33, 0xdd); // 66 hex chars
    const line = formatBitcoinCore(
      encryptionKey,
      encryptionSalt,
      200460,
      ckey,
      publicKey
    );
    expect(line).toBe(
      `$bitcoin$96$${encryptionKey.toString("hex")}$16$${encryptionSalt.toString("hex")}` +
        `$200460$96$${ckey.toString("hex")}$66$${publicKey.toString("hex")}`
    );
  });

  it("formatScrypt produces the SCRYPT:N:r:p:b64salt:b64hash format", () => {
    const salt = Buffer.from("test-salt");
    const hash = Buffer.alloc(32, 0xee);
    const line = formatScrypt(16384, 8, 8, salt, hash);
    expect(line).toBe(
      `SCRYPT:16384:8:8:${salt.toString("base64")}:${hash.toString("base64")}`
    );
  });
});

describe("hashcatEnv", () => {
  it("includes the CUDA library path in LD_LIBRARY_PATH", () => {
    const orig = process.env.LD_LIBRARY_PATH;
    process.env.LD_LIBRARY_PATH = "/orig/lib";
    try {
      const env = hashcatEnv();
      expect(env.LD_LIBRARY_PATH).toContain("/home/shax/Apps/cuda13-compat/lib64");
      expect(env.LD_LIBRARY_PATH).toBe(
        "/home/shax/Apps/cuda13-compat/lib64:/orig/lib"
      );
    } finally {
      if (orig === undefined) delete process.env.LD_LIBRARY_PATH;
      else process.env.LD_LIBRARY_PATH = orig;
    }
  });
});
