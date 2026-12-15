// Secret-input resolver tests (task S — argv-leak security fix).
//
// OFFLINE ONLY. All three secret-carrying commands (path-scan,
// passphrase-crack, seed-recover) resolve their mnemonic/phrase AND their
// optional passphrase through the shared resolveSecretInput(): the legacy
// direct flag (argv leaks via ps aux + shell history), a --*-file, or a
// --*-stdin. This file pins the resolver matrix for every flag family
// (mnemonic, phrase, passphrase); the real commander actions are driven
// end-to-end in tests/integration/secret-input-cli.test.ts.

import { describe, it, expect, beforeAll, afterAll } from "vitest";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

import { resolveSecretInput } from "../../src/cli/secret-input.js";

const ORACLE_MNEMONIC =
  "fortune balcony kiss bottom dream obey repair legal actress hurdle offer dry";

const ORACLE_PARTIAL =
  "fortune ? kiss bottom dream obey repair legal actress hurdle offer dry";

let dir: string;

/** Write a secret file (0600, like the help text recommends); returns its path. */
function writeSecret(name: string, content: string): string {
  const path = join(dir, name);
  writeFileSync(path, content, { mode: 0o600 });
  return path;
}

beforeAll(() => {
  dir = mkdtempSync(join(tmpdir(), "secret-input-"));
});

afterAll(() => {
  rmSync(dir, { recursive: true, force: true });
});

describe("resolveSecretInput — source resolution", () => {
  it("1. direct flag passes through byte-for-byte (backward compat, no trim)", () => {
    const result = resolveSecretInput({
      command: "path-scan",
      name: "mnemonic",
      direct: "  spaced direct value  ",
    });
    expect(result).toEqual({ ok: true, value: "  spaced direct value  " });
  });

  it("2. no source given errors and points at the new options", () => {
    const result = resolveSecretInput({ command: "path-scan", name: "mnemonic" });
    expect(result.ok).toBe(false);
    if (!result.ok) {
      expect(result.error).toContain("no mnemonic provided");
      expect(result.error).toContain("--mnemonic-file");
      expect(result.error).toContain("--mnemonic-stdin");
    }
  });

  it("3. more than one source errors and names every offending flag", () => {
    const result = resolveSecretInput({
      command: "passphrase-crack",
      name: "mnemonic",
      direct: ORACLE_MNEMONIC,
      file: writeSecret("two-sources.txt", ORACLE_MNEMONIC),
      stdin: true,
    });
    expect(result.ok).toBe(false);
    if (!result.ok) {
      expect(result.error).toContain("give exactly one mnemonic source");
      expect(result.error).toContain("--mnemonic");
      expect(result.error).toContain("--mnemonic-file");
      expect(result.error).toContain("--mnemonic-stdin");
      // Errors never carry the secret content.
      expect(result.error).not.toContain("fortune");
    }
  });
});

describe("resolveSecretInput — file source", () => {
  it("4. file input works and a trailing newline (echo) is trimmed", () => {
    const path = writeSecret("with-newline.txt", `${ORACLE_MNEMONIC}\n`);
    const result = resolveSecretInput({
      command: "path-scan",
      name: "mnemonic",
      file: path,
    });
    expect(result).toEqual({ ok: true, value: ORACLE_MNEMONIC });
  });

  it("5. missing file errors clearly (names the flag and the path, no crash)", () => {
    const missing = join(dir, "does-not-exist.txt");
    const result = resolveSecretInput({
      command: "path-scan",
      name: "mnemonic",
      file: missing,
    });
    expect(result.ok).toBe(false);
    if (!result.ok) {
      expect(result.error).toContain("cannot read --mnemonic-file");
      expect(result.error).toContain("does-not-exist.txt");
      expect(result.error).toContain("ENOENT");
    }
  });

  it("6. whitespace-only file content is rejected as empty after trimming", () => {
    const path = writeSecret("blank.txt", "\n\n  \n");
    const result = resolveSecretInput({
      command: "path-scan",
      name: "mnemonic",
      file: path,
    });
    expect(result.ok).toBe(false);
    if (!result.ok) {
      expect(result.error).toContain("empty after trimming");
    }
  });

  it("7. phrase-file preserves interior ? markers, trimming only the ends", () => {
    const path = writeSecret("phrase.txt", `  ${ORACLE_PARTIAL}\r\n`);
    const result = resolveSecretInput({
      command: "seed-recover",
      name: "phrase",
      file: path,
    });
    expect(result).toEqual({ ok: true, value: ORACLE_PARTIAL });
    if (result.ok) {
      expect(result.value).toContain("?");
    }
  });
});

describe("resolveSecretInput — stdin source", () => {
  it("8. stdin input works and a trailing newline is trimmed", () => {
    const result = resolveSecretInput({
      command: "path-scan",
      name: "mnemonic",
      stdin: true,
      readStdin: () => `${ORACLE_MNEMONIC}\n`,
    });
    expect(result).toEqual({ ok: true, value: ORACLE_MNEMONIC });
  });

  it("9. empty stdin (bare newline from echo) is rejected", () => {
    const result = resolveSecretInput({
      command: "path-scan",
      name: "mnemonic",
      stdin: true,
      readStdin: () => "\n",
    });
    expect(result.ok).toBe(false);
    if (!result.ok) {
      expect(result.error).toContain("--mnemonic-stdin");
      expect(result.error).toContain("empty after trimming");
    }
  });

  it("10. a stdin read failure errors clearly", () => {
    const result = resolveSecretInput({
      command: "seed-recover",
      name: "phrase",
      stdin: true,
      readStdin: () => {
        throw new Error("EBADF: bad file descriptor");
      },
    });
    expect(result.ok).toBe(false);
    if (!result.ok) {
      expect(result.error).toContain("cannot read --phrase-stdin");
      expect(result.error).toContain("EBADF");
    }
  });
});

describe("resolveSecretInput — passphrase family (optional secret)", () => {
  const PASSPHRASE = "MirrorBreak77#";

  it("11. direct passphrase passes through byte-for-byte (backward compat, no trim)", () => {
    const result = resolveSecretInput({
      command: "path-scan",
      name: "passphrase",
      direct: ` ${PASSPHRASE} `,
    });
    expect(result).toEqual({ ok: true, value: ` ${PASSPHRASE} ` });
  });

  it("12. passphrase-file works and a trailing newline (echo) is trimmed", () => {
    const path = writeSecret("passphrase.txt", `${PASSPHRASE}\n`);
    const result = resolveSecretInput({
      command: "path-scan",
      name: "passphrase",
      file: path,
    });
    expect(result).toEqual({ ok: true, value: PASSPHRASE });
  });

  it("13. passphrase-stdin works and surrounding whitespace is trimmed", () => {
    const result = resolveSecretInput({
      command: "seed-recover",
      name: "passphrase",
      stdin: true,
      readStdin: () => `  ${PASSPHRASE} \n`,
    });
    expect(result).toEqual({ ok: true, value: PASSPHRASE });
  });

  it("14. more than one passphrase source errors and names the offending flags, never the secret", () => {
    const result = resolveSecretInput({
      command: "path-scan",
      name: "passphrase",
      direct: PASSPHRASE,
      file: writeSecret("two-passphrase.txt", PASSPHRASE),
    });
    expect(result.ok).toBe(false);
    if (!result.ok) {
      expect(result.error).toContain("give exactly one passphrase source");
      expect(result.error).toContain("--passphrase");
      expect(result.error).toContain("--passphrase-file");
      expect(result.error).not.toContain(PASSPHRASE);
    }
  });
});