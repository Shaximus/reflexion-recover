// Bitcoin Core wallet.dat end-to-end integration test.
//
// Full pipeline against the synthetic `tests/fixtures/bitcoin-core/wallet-mkey.json`:
//   parse -> verify -> decrypt -> (address re-derivation via bitcoinjs-lib from
//   the recovered key). Also exercises the best-effort BerkeleyDB scan and the
//   SQLite path (built on the same JSON record). OFFLINE ONLY.

import { describe, it, expect, beforeAll, afterAll } from "vitest";
import { readFileSync, mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import Database from "better-sqlite3";
import { BitcoinCorePlugin } from "../../src/plugins/bitcoin-core/plugin.js";
import type { WalletInput } from "../../src/types/wallet.js";

const plugin = new BitcoinCorePlugin();

const here = fileURLToPath(import.meta.url);
// here = <root>/tests/integration/bitcoin-core-e2e.test.ts ; fixtures in <root>/tests/fixtures
const FIXTURE = join(here, "..", "..", "fixtures", "bitcoin-core", "wallet-mkey.json");
const ANSWERS = join(here, "..", "..", "fixtures", "bitcoin-core", "test-answers.json");

function loadFixtureBuffer(): Buffer {
  return Buffer.from(readFileSync(FIXTURE, "utf8"));
}

type Answers = {
  test_password: string;
  test_master_key: string;
  test_private_key: string;
  expected_legacy_address: string;
  expected_segwit_address: string;
};

function loadAnswers(): Answers {
  return JSON.parse(readFileSync(ANSWERS, "utf8"));
}

describe("Bitcoin Core wallet.dat — e2e", () => {
  const answers = loadAnswers();
  const json = loadFixtureBuffer();

  // -------------------------------------------------------------------------
  // 1. JSON mkey record (the primary, exact path)
  // -------------------------------------------------------------------------
  describe("JSON mkey", () => {
    it("full pipeline: parse -> verify -> decrypt -> recover key + addresses", () => {
      const params = plugin.parse({ kind: "buffer", data: json });
      expect(params.walletType).toBe("bitcoin-core");

      // Fast-path verification.
      expect(plugin.verify(answers.test_password, params)).toEqual({ found: true });
      expect(plugin.verify("not-the-password", params)).toEqual({ found: false });

      // Full decryption.
      const result = plugin.decrypt(answers.test_password, params);
      expect(result.privateKeys).toContain(answers.test_private_key);

      // Address re-derivation from the recovered key (bitcoinjs-lib, offline).
      const legacy = result.addresses.find((a) => a.chain === "bitcoin");
      const segwit = result.addresses.find((a) => a.chain === "bitcoin-segwit");
      expect(legacy?.address).toBe(answers.expected_legacy_address);
      expect(segwit?.address).toBe(answers.expected_segwit_address);
    });
  });

  // -------------------------------------------------------------------------
  // 2. BerkeleyDB best-effort scan (magic \x00\x05\x31\x16 + JSON payload)
  // -------------------------------------------------------------------------
  describe("BerkeleyDB best-effort scan", () => {
    it("scans the JSON mkey out of a BerkeleyDB-shaped buffer", () => {
      const bdb = Buffer.concat([
        Buffer.from([0x00, 0x05, 0x31, 0x16, 0x00, 0x00, 0x00, 0x00]),
        json,
      ]);
      const params = plugin.parse({ kind: "buffer", data: bdb });
      expect(plugin.verify(answers.test_password, params)).toEqual({ found: true });
      const result = plugin.decrypt(answers.test_password, params);
      expect(result.privateKeys).toContain(answers.test_private_key);
    });
  });

  // -------------------------------------------------------------------------
  // 3. SQLite path (a real SQLite wallet file carrying the JSON mkey)
  // -------------------------------------------------------------------------
  describe("SQLite", () => {
    let dir: string;
    let dbPath: string;

    beforeAll(() => {
      dir = mkdtempSync(join(tmpdir(), "btc-core-e2e-"));
      dbPath = join(dir, "wallet.sqlite");
      const db = new Database(dbPath);
      db.exec("CREATE TABLE wallet_kv (key TEXT, value TEXT)");
      db.prepare("INSERT INTO wallet_kv (key, value) VALUES (?, ?)").run(
        "mkey",
        readFileSync(FIXTURE, "utf8")
      );
      db.close();
    });

    afterAll(() => {
      rmSync(dir, { recursive: true, force: true });
    });

    it("reads the mkey from a SQLite wallet and decrypts", () => {
      const input: WalletInput = { kind: "path", path: dbPath };
      const params = plugin.parse(input);
      expect(plugin.verify(answers.test_password, params)).toEqual({ found: true });
      const result = plugin.decrypt(answers.test_password, params);
      expect(result.privateKeys).toContain(answers.test_private_key);
      const segwit = result.addresses.find((a) => a.chain === "bitcoin-segwit");
      expect(segwit?.address).toBe(answers.expected_segwit_address);
    });
  });

  // -------------------------------------------------------------------------
  // 4. Defensiveness
  // -------------------------------------------------------------------------
  it("decrypt never throws on a wrong password", () => {
    const params = plugin.parse({ kind: "buffer", data: json });
    expect(() => plugin.decrypt("definitely-wrong", params)).not.toThrow();
    const result = plugin.decrypt("definitely-wrong", params);
    expect(result.privateKeys.length).toBe(0);
    expect(result.addresses.length).toBe(0);
  });
});
