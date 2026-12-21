import { describe, expect, it } from "vitest";
import { mkdtempSync, readFileSync, statSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { writeTokenFile } from "./token-file.js";

describe("writeTokenFile", () => {
  it("writes the token to a file only the owner can read, in a directory only the owner can enter", () => {
    const base = mkdtempSync(join(tmpdir(), "tokfile-"));
    const dir = join(base, "nested");
    const path = writeTokenFile("abc123", dir);
    expect(path).toBe(join(dir, "ui-token"));
    expect(readFileSync(path, "utf8")).toBe("abc123\n");
    expect(statSync(path).mode & 0o777).toBe(0o600);
    expect(statSync(dir).mode & 0o777).toBe(0o700);
  });

  it("replaces an older token and tightens a file that was too permissive", () => {
    const dir = mkdtempSync(join(tmpdir(), "tokfile-"));
    writeFileSync(join(dir, "ui-token"), "old\n", { mode: 0o644 });
    const path = writeTokenFile("new", dir);
    expect(readFileSync(path, "utf8")).toBe("new\n");
    expect(statSync(path).mode & 0o777).toBe(0o600);
  });
});
