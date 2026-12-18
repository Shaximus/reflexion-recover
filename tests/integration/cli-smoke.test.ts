// Integration smoke test for the `recover` CLI.
//
// OFFLINE ONLY. Exercises the command handlers directly (no process spawn) to
// prove:
//   - the program registers all subcommands (count asserted below),
//   - `recover identify` classifies the synthetic keplr vault as "keplr",
//   - `recover decrypt` with the correct password + correct expected address
//     reports CONFIRMED, and — critically (guide §8.4) — the recovered
//     password/mnemonic reach the TERMINAL but NEVER the log file.
//
// Uses only the synthetic keplr fixture + its known answers.

import { describe, it, expect, beforeAll, afterAll } from "vitest";
import { readFileSync, mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { Writable } from "node:stream";

import { buildProgram } from "../../src/cli/index.js";
import { runIdentify } from "../../src/cli/commands/identify.js";
import { runDecrypt } from "../../src/cli/commands/decrypt.js";
import { deriveAddressForMnemonic } from "../../src/decrypt/index.js";
import { createContext } from "../../src/cli/context.js";

const here = fileURLToPath(import.meta.url);
// here = <root>/tests/integration/cli-smoke.test.ts ; fixtures in <root>/tests/fixtures
const FIXTURE = join(here, "..", "..", "fixtures", "keplr", "test-vault.json");
const ANSWERS = join(here, "..", "..", "fixtures", "keplr", "test-answers.json");

function loadAnswers(): {
  test_password: string;
  test_mnemonic: string;
  expected_cosmos_address: string;
} {
  return JSON.parse(readFileSync(ANSWERS, "utf8"));
}

/** An accumulating Writable so we can capture terminal output without a real TTY. */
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

/** Read a log file, returning "" if it was never created. */
function readLog(path: string): string {
  try {
    return readFileSync(path, "utf8");
  } catch {
    return "";
  }
}

describe("recover CLI — smoke", () => {
  let dir: string;
  beforeAll(() => {
    dir = mkdtempSync(join(tmpdir(), "cli-smoke-"));
  });
  afterAll(() => {
    rmSync(dir, { recursive: true, force: true });
  });

  const answers = loadAnswers();

  it("registers all 15 subcommands", () => {
    const program = buildProgram();
    const names = program.commands.map((c) => c.name()).sort();
    expect(names).toEqual(
      expect.arrayContaining([
        "identify",
        "crack",
        "seed-recover",
        "passphrase-crack",
        "path-scan",
        "brain-crack",
        "decrypt",
        "intake",
        "forensics",
        "artifacts",
        "key-forensics",
        "solana",
        "report",
        "wipe",
        "xray",
      ])
    );
    expect(names).toHaveLength(15);
  });

  it("identify reports the synthetic vault as keplr", async () => {
    const { out, text } = makeSink();
    const ctx = createContext({ verbose: true }, out);

    const result = await runIdentify({ file: FIXTURE, ctx });
    expect(result.ok).toBe(true);
    expect(result.type).toBe("keplr");
    expect(result.detected).toBe(true);
    expect(result.confidence).toBeGreaterThanOrEqual(0.9);

    // The terminal report names keplr ...
    expect(text()).toContain("keplr");

    // ... and leaks no secret value (the cipher/mac/salt are redacted).
    expect(text()).not.toContain(answers.test_password);
    expect(text()).not.toContain(answers.test_mnemonic);
    // redactedParams must not carry the raw ciphertext / mac.
    expect(JSON.stringify(result.redactedParams)).not.toContain(
      "6531163c8c5a940f5fff9de726e76c8eec0adf42481ee6d35dad0de38a27dc86"
    );
  });

  it("decrypt confirms the correct password + correct address (guide §8.4)", async () => {
    const sink = makeSink();
    const logFile = join(dir, "decrypt.log");
    const ctx = createContext({ verbose: true, logFile }, sink.out);

    const result = await runDecrypt({
      walletFile: FIXTURE,
      password: answers.test_password,
      expectedAddress: answers.expected_cosmos_address,
      ctx,
    });

    // Reports success / confirmed.
    expect(result.confirmed).toBe(true);
    expect(result.status).toBe("confirmed");
    expect(result.verified).toBe(true);
    expect(sink.text()).toContain("CONFIRMED");

    // The recovered mnemonic reaches the TERMINAL (reportSecret -> out).
    expect(sink.text()).toContain(answers.test_mnemonic);

    // ... but is NEVER written to the log file (guide §8.4).
    const log = readLog(logFile);
    expect(log).not.toContain(answers.test_mnemonic);
    expect(log).not.toContain(answers.test_password);
  });

  it("decrypt reports not_confirmed for the correct password + a WRONG address", async () => {
    const sink = makeSink();
    const logFile = join(dir, "decrypt-wrong.log");
    const ctx = createContext({ verbose: true, logFile }, sink.out);

    // A valid cosmos address from a DIFFERENT mnemonic -> the gate must reject it.
    const wrongAddress =
      deriveAddressForMnemonic(
        "legal winner thank year wave sausage worth useful legal news when penny",
        "keplr"
      ) ?? "cosmos1nottheaddress";
    const result = await runDecrypt({
      walletFile: FIXTURE,
      password: answers.test_password,
      expectedAddress: wrongAddress,
      ctx,
    });
    expect(result.confirmed).toBe(false);
    expect(result.status).toBe("not_confirmed");
    expect(result.verified).toBe(true);
    expect(sink.text()).toContain("NOT CONFIRMED");
    // Even on rejection, no secret material lands in the log.
    const log = readLog(logFile);
    expect(log).not.toContain(answers.test_password);
  });
});
