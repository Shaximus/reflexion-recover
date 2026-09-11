// Tests for src/identify: the offline wallet detector + the plugin registry.
//
// Everything runs OFFLINE. The detector is a pure local function; the registry
// is the single mapping point from WalletType -> plugin. We prove:
//   - real/synthetic Keplr vault  -> keplr   (confidence >= 0.9)
//   - metamask-shaped JSON        -> metamask
//   - electrum-shaped JSON        -> electrum
//   - bitcoin-core-shaped JSON    -> bitcoin-core
//   - a "6P" base58check string   -> bip38
//   - a random buffer             -> unknown  (confidence < 0.5)
//   - getPlugin("keplr") gives a working verify()
//   - getPlugin("metamask") now gives a working plugin
//   - getPlugin("bip38") now gives a working plugin
//   - getPlugin("unknown") throws (no plugin registered for "unknown")

import { describe, it, expect } from "vitest";
import { fileURLToPath } from "node:url";
import { join } from "node:path";
import { readFileSync } from "node:fs";
import { detectWallet, getPlugin } from "../../src/identify/index.js";
import type { WalletInput } from "../../src/types/wallet.js";

const here = fileURLToPath(import.meta.url);
// here = <root>/tests/unit/identifier.test.ts ; fixtures live in <root>/tests/fixtures
const FIXTURE = join(here, "..", "..", "fixtures", "keplr", "test-vault.json");

// A real, valid BIP-38-encrypted-key string (base58check, starts with "6P").
// Built with bs58check over a 68-byte payload; it round-trips its checksum.
const BIP38_KEY =
  "6P17CRyrYvibjLjMueW7FqX2AsZ5aoPEAcnYd2Ctm7BdVDiybNAHiYitGZVm37SN8yfa9Q4vptMUy9Rav4XHp8kXYYDp3TXtM";

describe("detectWallet", () => {
  it("detects the synthetic keplr vault from a file path", () => {
    const result = detectWallet({ kind: "path", path: FIXTURE } satisfies WalletInput);
    expect(result.type).toBe("keplr");
    expect(result.confidence).toBeGreaterThanOrEqual(0.9);
  });

  it("detects the keplr vault from a JSON text buffer", () => {
    const text: string = readFileSync(FIXTURE, "utf8");
    const result = detectWallet({ kind: "text", text } satisfies WalletInput);
    expect(result.type).toBe("keplr");
    expect(result.confidence).toBeGreaterThanOrEqual(0.9);
    // extractedParams carries the recognized (non-sensitive) JSON structure.
    expect(result.extractedParams.userPasswordSalt).toBe("73f26dc37fbd83cfa9b86a6a0341d377");
  });

  it("distinguishes keplr from metamask (both have a KeyringController-free vault)", () => {
    const metamask: WalletInput = {
      kind: "text",
      text: JSON.stringify({
        KeyringController: {
          version: 3,
          id: "mm-001",
          crypto: {
            cipher: "aes-128-ctr",
            iv: "a1b2c3",
            ciphertext: "deadbeef",
            mac: { salt: "ff", iterations: 1, dklen: 8, algorithm: "pbkdf2" },
          },
        },
        vault: { data: "c0ffee", iv: "deadbe", salt: "cafe", type: "Keyring" },
        version: 15,
      }),
    };
    const result = detectWallet(metamask);
    expect(result.type).toBe("metamask");
    expect(result.confidence).toBeGreaterThanOrEqual(0.9);
    expect(result.version).toBe("15");
  });

  it("detects a fake electrum JSON", () => {
    const result = detectWallet({
      kind: "text",
      text: JSON.stringify({
        wallet_type: "standard",
        keystore: { wallet_type: "BIP0039", seed_version: 1 },
      }),
    });
    expect(result.type).toBe("electrum");
    expect(result.confidence).toBeGreaterThanOrEqual(0.9);
  });

  it("detects a fake bitcoin-core JSON (mkey)", () => {
    const result = detectWallet({
      kind: "text",
      text: JSON.stringify({
        mkey: {
          crypted: "abcdef0123456789",
          salt: "0102030405060708090a0b0c0d0e0f10",
          iv: "0011223344556677",
          mac: "1234567890abcdef",
          iterations: 4000,
          version: 1,
        },
      }),
    });
    expect(result.type).toBe("bitcoin-core");
    expect(result.confidence).toBeGreaterThanOrEqual(0.9);
  });

  it("detects a Base58Check string starting with 6P as bip38", () => {
    expect(BIP38_KEY.startsWith("6P")).toBe(true);
    const result = detectWallet({ kind: "text", text: BIP38_KEY });
    expect(result.type).toBe("bip38");
    expect(result.confidence).toBeGreaterThanOrEqual(0.9);
    expect(result.extractedParams.prefix).toBe("6P");
  });

  it("returns unknown for a random buffer with confidence < 0.5", () => {
    const result = detectWallet({
      kind: "buffer",
      data: Buffer.from("not-a-wallet-just-random-bytes-for-testing-purposes"),
    });
    expect(result.type).toBe("unknown");
    expect(result.confidence).toBeLessThan(0.5);
  });

  it("returns unknown for a non-JSON, non-magic text", () => {
    const result = detectWallet({ kind: "text", text: "hello world, this is not a wallet" });
    expect(result.type).toBe("unknown");
    expect(result.confidence).toBeLessThan(0.5);
  });
});

describe("getPlugin (the single type -> plugin mapping)", () => {
  it("returns a Keplr plugin with a working verify() method", () => {
    const plugin = getPlugin("keplr");
    expect(plugin).toBeDefined();
    expect(plugin.type).toBe("keplr");
    expect(typeof plugin.verify).toBe("function");

    // Exercise verify(): it must not throw and must report a wrong password.
    const params = plugin.parse({ kind: "path", path: FIXTURE });
    const out = plugin.verify("this-is-not-the-right-password", params);
    expect(out).toEqual({ found: false });
  });

  it("resolves the metamask plugin from the registry", () => {
    const plugin = getPlugin("metamask");
    expect(plugin.type).toBe("metamask");
    expect(typeof plugin.verify).toBe("function");
    expect(typeof plugin.decrypt).toBe("function");
  });

  it("resolves the bip38 plugin from the registry", () => {
    const plugin = getPlugin("bip38");
    expect(plugin.type).toBe("bip38");
    expect(typeof plugin.verify).toBe("function");
    expect(typeof plugin.decrypt).toBe("function");
  });

  it("throws for an unregistered type (unknown)", () => {
    expect(() => getPlugin("unknown")).toThrow();
  });
});
