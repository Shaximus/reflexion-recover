// Integration tests for the secret input sources (task S — argv-leak fix).
//
// OFFLINE ONLY. Drives the REAL commander program (buildProgram) through
// parseAsync so the full action-handler path runs: flag surface ->
// resolveSecretInput -> runX -> terminal output. Terminal output is captured
// by spying on process.stdout.write (the sink the real CLI uses); stdin is
// simulated by intercepting readFileSync(0) via a vi.mock on node:fs.
//
// Fixture values follow tests/unit/passphrase-crack.test.ts: the oracle
// mnemonic is valid BIP-39 (own checksum) and every expected address is
// derived LOCALLY through the same pipeline the commands use.

import { describe, it, expect, beforeAll, afterAll, beforeEach, afterEach, vi } from "vitest";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

import { mnemonicToSeedSync, validateMnemonic } from "bip39";

// Mock node:fs so the default stdin reader (readFileSync(0, "utf8")) reads the
// mutable h.stdin instead of the real fd 0; every other fs call passes through.
const h = vi.hoisted(() => ({ stdin: "" }));

vi.mock("node:fs", async (importOriginal) => {
  const actual = await importOriginal<typeof import("node:fs")>();
  return {
    ...actual,
    readFileSync: (path: unknown, options?: unknown) =>
      path === 0
        ? h.stdin
        : (actual.readFileSync as (...args: unknown[]) => unknown)(path, options),
  } as typeof actual;
});

import { buildProgram } from "../../src/cli/index.js";
import { deriveAddresses } from "../../src/seed-recover/derive.js";

const ORACLE_MNEMONIC =
  "fortune balcony kiss bottom dream obey repair legal actress hurdle offer dry";

/** One word of the oracle phrase removed (word 2, "balcony" -> "?"). */
const ORACLE_PARTIAL =
  "fortune ? kiss bottom dream obey repair legal actress hurdle offer dry";

/** Oracle mnemonic -> m/44'/118'/0'/0/0 (pinned in tests/unit/seed-recover.test.ts). */
const ORACLE_COSMOS = "cosmos1nptjyl3hlhnkm786cm98q5rcgje9c7xmjmd456";

/** The oracle's BIP-44 legacy BTC address, derived locally (index 0). */
const ORACLE_BTC_LEGACY = deriveAddresses(
  mnemonicToSeedSync(ORACLE_MNEMONIC, ""),
  "btc",
  1
)[0]?.address;

let dir: string;
let savedExitCode: typeof process.exitCode;

/** Run the real CLI with argv; captures everything written to process.stdout. */
async function runCli(argv: string[]): Promise<string> {
  const chunks: string[] = [];
  const spy = vi
    .spyOn(process.stdout, "write")
    .mockImplementation(((chunk: string | Uint8Array): boolean => {
      chunks.push(typeof chunk === "string" ? chunk : Buffer.from(chunk).toString("utf8"));
      return true;
    }) as typeof process.stdout.write);
  try {
    const program = buildProgram();
    await program.parseAsync(["node", "cli", ...argv]);
  } finally {
    spy.mockRestore();
  }
  return chunks.join("");
}

beforeAll(() => {
  dir = mkdtempSync(join(tmpdir(), "secret-input-cli-"));
  savedExitCode = process.exitCode;
  // Sanity: the oracle phrase is valid, so a failure below can never be
  // "invalid mnemonic for the wrong reason".
  expect(validateMnemonic(ORACLE_MNEMONIC)).toBe(true);
  expect(ORACLE_BTC_LEGACY).toBeDefined();
});

afterAll(() => {
  process.exitCode = savedExitCode;
  rmSync(dir, { recursive: true, force: true });
});

beforeEach(() => {
  h.stdin = "";
  process.exitCode = undefined;
});

afterEach(() => {
  process.exitCode = savedExitCode;
});

describe("CLI surface — secret input options (task S)", () => {
  it("registers the file/stdin options on all three commands; direct flag now optional; program count is 15 (task H added solana, network-xray added xray)", () => {
    const program = buildProgram();
    expect(program.commands).toHaveLength(15);

    const expectations: Array<[string, string]> = [
      ["path-scan", "mnemonic"],
      ["passphrase-crack", "mnemonic"],
      ["seed-recover", "phrase"],
    ];
    for (const [commandName, flagName] of expectations) {
      const cmd = program.commands.find((c) => c.name() === commandName);
      if (!cmd) throw new Error(`test setup: command "${commandName}" not registered`);
      const longs = cmd.options.map((o) => o.long);
      expect(longs, `${commandName} --${flagName}`).toContain(`--${flagName}`);
      expect(longs, `${commandName} --${flagName}-file`).toContain(`--${flagName}-file`);
      expect(longs, `${commandName} --${flagName}-stdin`).toContain(`--${flagName}-stdin`);
      // The direct flag stays for backward compat but is no longer required.
      const direct = cmd.options.find((o) => o.long === `--${flagName}`);
      expect(direct?.mandatory, `${commandName} --${flagName} optional`).toBeFalsy();
    }

    // The OPTIONAL passphrase family (Task S follow-up): path-scan and
    // seed-recover expose --passphrase-file / --passphrase-stdin too.
    for (const commandName of ["path-scan", "seed-recover"]) {
      const cmd = program.commands.find((c) => c.name() === commandName);
      if (!cmd) throw new Error(`test setup: command "${commandName}" not registered`);
      const longs = cmd.options.map((o) => o.long);
      expect(longs, `${commandName} --passphrase-file`).toContain("--passphrase-file");
      expect(longs, `${commandName} --passphrase-stdin`).toContain("--passphrase-stdin");
    }
  });
});

describe("path-scan — file and stdin input end-to-end", () => {
  it("derives addresses from --mnemonic-file WITH the trailing newline echo adds", async () => {
    const file = join(dir, "mnemonic.txt");
    // Exactly what `echo "..." > file` produces: trailing \n.
    writeFileSync(file, `${ORACLE_MNEMONIC}\n`, { mode: 0o600 });

    const out = await runCli([
      "path-scan",
      "--mnemonic-file",
      file,
      "--coin",
      "btc",
      "--depth",
      "1",
    ]);

    // Trim worked: an untrimmed phrase would fail validateMnemonic instead.
    expect(out).not.toContain("invalid mnemonic");
    expect(out).toContain("derivation paths for mnemonic");
    expect(out).toContain(ORACLE_BTC_LEGACY as string);
    expect(process.exitCode).toBeUndefined();
  });

  it("derives addresses from --mnemonic-stdin (piped, trailing newline trimmed)", async () => {
    h.stdin = `${ORACLE_MNEMONIC}\n`;

    const out = await runCli([
      "path-scan",
      "--mnemonic-stdin",
      "--coin",
      "btc",
      "--depth",
      "1",
    ]);

    expect(out).not.toContain("invalid mnemonic");
    expect(out).toContain(ORACLE_BTC_LEGACY as string);
    expect(process.exitCode).toBeUndefined();
  });

  it("errors clearly when NO input source is given (points at the new options)", async () => {
    const out = await runCli(["path-scan", "--coin", "btc", "--depth", "1"]);

    expect(out).toContain("no mnemonic provided");
    expect(out).toContain("--mnemonic-file");
    expect(out).toContain("--mnemonic-stdin");
    expect(process.exitCode).toBe(1);
  });

  it("errors clearly when MORE THAN ONE input source is given", async () => {
    const file = join(dir, "two-sources.txt");
    writeFileSync(file, ORACLE_MNEMONIC, { mode: 0o600 });
    h.stdin = ORACLE_MNEMONIC;

    const out = await runCli([
      "path-scan",
      "--mnemonic",
      ORACLE_MNEMONIC,
      "--mnemonic-file",
      file,
      "--coin",
      "btc",
    ]);

    expect(out).toContain("give exactly one mnemonic source");
    expect(out).toContain("--mnemonic");
    expect(out).toContain("--mnemonic-file");
    expect(process.exitCode).toBe(1);
  });
});

describe("path-scan — optional passphrase sources (--passphrase-file/-stdin)", () => {
  const PASSPHRASE = "MirrorBreak77#";

  /** The oracle's BIP-44 legacy BTC address WITH the passphrase (index 0). */
  const ORACLE_BTC_LEGACY_WITH_PASS = deriveAddresses(
    mnemonicToSeedSync(ORACLE_MNEMONIC, PASSPHRASE),
    "btc",
    1
  )[0]?.address;

  it("derives with --mnemonic-file + --passphrase-file (trailing newline trimmed)", async () => {
    const mnemonicFile = join(dir, "ps-mnemonic.txt");
    const passFile = join(dir, "ps-passphrase.txt");
    writeFileSync(mnemonicFile, `${ORACLE_MNEMONIC}\n`, { mode: 0o600 });
    writeFileSync(passFile, `${PASSPHRASE}\n`, { mode: 0o600 });

    const out = await runCli([
      "path-scan",
      "--mnemonic-file",
      mnemonicFile,
      "--passphrase-file",
      passFile,
      "--coin",
      "btc",
      "--depth",
      "1",
    ]);

    expect(out).toContain("derivation paths for mnemonic");
    // The with-passphrase address derives and prints...
    expect(out).toContain(ORACLE_BTC_LEGACY_WITH_PASS as string);
    // ...and the no-passphrase address does NOT (proves the passphrase applied).
    if (ORACLE_BTC_LEGACY !== undefined) {
      expect(out).not.toContain(ORACLE_BTC_LEGACY);
    }
    expect(process.exitCode).toBeUndefined();
  });

  it("derives with --mnemonic + --passphrase-stdin", async () => {
    h.stdin = `${PASSPHRASE}\n`;

    const out = await runCli([
      "path-scan",
      "--mnemonic",
      ORACLE_MNEMONIC,
      "--passphrase-stdin",
      "--coin",
      "btc",
      "--depth",
      "1",
    ]);

    expect(out).toContain(ORACLE_BTC_LEGACY_WITH_PASS as string);
    expect(process.exitCode).toBeUndefined();
  });

  it("errors when two passphrase sources are given at once", async () => {
    const passFile = join(dir, "ps-two-passphrases.txt");
    writeFileSync(passFile, PASSPHRASE, { mode: 0o600 });

    const out = await runCli([
      "path-scan",
      "--mnemonic",
      ORACLE_MNEMONIC,
      "--passphrase",
      PASSPHRASE,
      "--passphrase-file",
      passFile,
      "--coin",
      "btc",
      "--depth",
      "1",
    ]);

    expect(out).toContain("give exactly one passphrase source");
    expect(out).toContain("--passphrase-file");
    expect(process.exitCode).toBe(1);
  });

  it("runs fine with NO passphrase source (the optional case is the common case)", async () => {
    const out = await runCli([
      "path-scan",
      "--mnemonic",
      ORACLE_MNEMONIC,
      "--coin",
      "btc",
      "--depth",
      "1",
    ]);

    expect(out).toContain(ORACLE_BTC_LEGACY as string);
    expect(process.exitCode).toBeUndefined();
  });
});

describe("seed-recover — file input end-to-end (? markers preserved)", () => {
  it("recovers the oracle mnemonic from --phrase-file with a trailing newline", async () => {
    const file = join(dir, "phrase.txt");
    writeFileSync(file, `${ORACLE_PARTIAL}\n`, { mode: 0o600 });

    const out = await runCli([
      "seed-recover",
      "--phrase-file",
      file,
      "--address",
      ORACLE_COSMOS,
      "--coin",
      "cosmos",
    ]);

    // The interior "?" marker survived the read + trim; the engine found it.
    expect(out).toContain("1 unknown word(s)");
    expect(out).toContain("RECOVERED");
    expect(process.exitCode).toBeUndefined();
  }, 60_000);
});