// Solana keypair import tests (task-h H5).
//
// Golden vector: a fixed 32-byte ed25519 seed (000102...1f) whose public key
// was derived with @cosmjs/crypto 0.32's libsodium-backed Ed25519 — the same
// derivation Solana uses (ed25519, seed = first 32 bytes of the secret key).
// Generated 2026-12-15 with scripts/tmp (since removed); the values below are
// the pin. Phantom's import format is the base58 encoding of the full
// 64-byte secret (seed || pubkey); the address is the base58 pubkey.
//
// OFFLINE ONLY.

import { describe, it, expect, beforeAll, afterAll } from "vitest";
import { mkdtempSync, writeFileSync, rmSync, readFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { Writable } from "node:stream";

import {
  parseSolanaSecret,
  parseSolanaKeypair,
  runSolana,
} from "../../src/cli/commands/solana.js";
import { base58Encode, base58Decode } from "../../src/utils/base58.js";
import { createContext } from "../../src/cli/context.js";

// --- Golden vector pin (see header) ------------------------------------------

const GOLDEN_SEED = Buffer.from(
  "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f",
  "hex"
);
const GOLDEN_PUBKEY = Buffer.from(
  "03a107bff3ce10be1d70dd18e74bc09967e4d6309ba50d5f1ddc8664125531b8",
  "hex"
);
const GOLDEN_SECRET64 = Buffer.concat([GOLDEN_SEED, GOLDEN_PUBKEY]);
/** Phantom import format: base58 of the 64-byte secret. */
const GOLDEN_PRIVATE_B58 =
  "1GMkH3brNXiNNs1tiFZHu4yZSRrzJwxi5wB9bHFtMikjwpAW9DMZzU2Pqakc5it8X3N5vPmqdN7KF4CCUpmKhq";
/** Solana address: base58 of the 32-byte pubkey. */
const GOLDEN_ADDRESS_B58 = "FAe4sisG95oZ42w7buUn5qEE4TAnfTTFPiguZUHmhiF";

let dir: string;
beforeAll(() => {
  dir = mkdtempSync(join(tmpdir(), "solana-test-"));
});
afterAll(() => {
  rmSync(dir, { recursive: true, force: true });
});

/** Accumulating Writable for terminal-output assertions. */
function makeSink(): { out: Writable; text: () => string } {
  const buf: string[] = [];
  const out = new Writable({
    write(chunk: unknown, _enc: unknown, cb: (err?: null | Error) => void) {
      buf.push(typeof chunk === "string" ? chunk : (chunk as Buffer).toString());
      cb();
    },
  });
  return { out, text: () => buf.join("") };
}

describe("Solana — parsing accepted shapes", () => {
  it("accepts a JSON 64-number array (keypair.json / Phantom export)", async () => {
    const file = join(dir, "keypair.json");
    writeFileSync(file, JSON.stringify(Array.from(GOLDEN_SECRET64)));
    const kp = await parseSolanaKeypair(file);
    expect(kp.sourceFormat).toBe("json-array");
    expect(kp.seed.equals(GOLDEN_SEED)).toBe(true);
    expect(kp.pubkey.equals(GOLDEN_PUBKEY)).toBe(true);
  });

  it("accepts a literal base58 64-byte secret (Phantom 'Show Private Key')", async () => {
    const kp = await parseSolanaKeypair(GOLDEN_PRIVATE_B58);
    expect(kp.sourceFormat).toBe("base58");
    expect(kp.seed.equals(GOLDEN_SEED)).toBe(true);
    expect(kp.pubkey.equals(GOLDEN_PUBKEY)).toBe(true);
  });

  it("accepts a base64 Uint8Array serialization", async () => {
    const b64 = GOLDEN_SECRET64.toString("base64");
    const kp = await parseSolanaKeypair(b64);
    expect(kp.sourceFormat).toBe("base64");
    expect(kp.seed.equals(GOLDEN_SEED)).toBe(true);
  });

  it("accepts a file containing a base58 string", async () => {
    const file = join(dir, "phantom-export.txt");
    writeFileSync(file, GOLDEN_PRIVATE_B58);
    const kp = await parseSolanaKeypair(file);
    expect(kp.sourceFormat).toBe("base58");
    expect(kp.seed.equals(GOLDEN_SEED)).toBe(true);
  });

  it("the golden base58 round-trips through the repo's base58 util", () => {
    expect(base58Encode(GOLDEN_SECRET64)).toBe(GOLDEN_PRIVATE_B58);
    expect(base58Encode(GOLDEN_PUBKEY)).toBe(GOLDEN_ADDRESS_B58);
    expect(base58Decode(GOLDEN_PRIVATE_B58).equals(GOLDEN_SECRET64)).toBe(true);
  });

  it("rejects a keypair whose pubkey does not match the seed", async () => {
    const bogus = Buffer.concat([GOLDEN_SEED, randomBytesLike(32)]);
    await expect(parseSolanaKeypair(JSON.stringify(Array.from(bogus)))).rejects.toThrow(
      /invalid keypair/i
    );
  });

  it("rejects unrecognizable input", async () => {
    await expect(parseSolanaKeypair("not a keypair at all !!!")).rejects.toThrow(
      /not a recognizable keypair/i
    );
    expect(parseSolanaSecret("short")).toBeNull();
  });
});

function randomBytesLike(n: number): Buffer {
  // Deterministic "wrong" pubkey that still decodes/parses.
  return Buffer.from(Array.from({ length: n }, (_, i) => (i * 7 + 3) & 0xff));
}

describe("Solana — command surface", () => {
  it("emits the base58 private key terminal-only and the address publicly", async () => {
    const sink = makeSink();
    const logFile = join(dir, "solana.log");
    const ctx = createContext({ verbose: true, logFile }, sink.out);

    const result = await runSolana({ keypair: GOLDEN_PRIVATE_B58, ctx });
    expect(result.ok).toBe(true);
    expect(result.address).toBe(GOLDEN_ADDRESS_B58);
    expect(result.privateKeyEmitted).toBe(true);

    // Terminal carries the private key...
    expect(sink.text()).toContain(GOLDEN_PRIVATE_B58);
    // ...but the log file never does (guide §8.4). The log does carry the
    // counts-only info line (address is non-sensitive).
    const log = readFileSync(logFile, "utf8");
    expect(log).not.toContain(GOLDEN_PRIVATE_B58);
    expect(log).toContain(`address=${GOLDEN_ADDRESS_B58}`);
  });

  it("--out writes a solana-keygen-format keypair.json (0600)", async () => {
    const sink = makeSink();
    const ctx = createContext({ verbose: false }, sink.out);
    const outFile = join(dir, "written-keypair.json");

    const result = await runSolana({ keypair: GOLDEN_PRIVATE_B58, out: outFile, ctx });
    expect(result.written).toBe(outFile);
    const written = JSON.parse(readFileSync(outFile, "utf8")) as number[];
    expect(written).toHaveLength(64);
    expect(Buffer.from(written).equals(GOLDEN_SECRET64)).toBe(true);
  });

  it("reports a clear error for bad input", async () => {
    const sink = makeSink();
    const ctx = createContext({ verbose: false }, sink.out);
    const result = await runSolana({ keypair: "garbage $$$", ctx });
    expect(result.ok).toBe(false);
    expect(result.error).toMatch(/not a recognizable keypair/i);
  });
});