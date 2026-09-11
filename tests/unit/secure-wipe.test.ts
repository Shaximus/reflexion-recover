// Tests for the secure (shred-equivalent) wipe (src/utils/secure-wipe.ts).
//
// Verifies, per guide §8.1:
//   - overwrite happens BEFORE unlink (data destroyed, not just unlinked),
//   - a full wipe leaves no file and removes the directory,
//   - the path-traversal guard refuses a target outside the session root,
//   - --dry-run reports what would be wiped without touching anything.
//
// OFFLINE ONLY: pure local file I/O.

import { describe, it, expect, beforeAll, afterAll } from "vitest";
import {
  mkdtempSync,
  writeFileSync,
  readFileSync,
  existsSync,
  mkdirSync,
  rmSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

import { wipeSessionDir, shredFile, WipeRefusalError } from "../../src/utils/secure-wipe.js";

// A distinctive secret payload so "overwritten" is a meaningful assertion, not a
// coincidence. (It is never the random overwrite content.)
const SECRET = "super-secret-mnemonic-legal-winner-thank-year-wave-sausage-worth";

let root: string;
beforeAll(() => {
  root = mkdtempSync(join(tmpdir(), "wipe-test-"));
});
afterAll(() => {
  rmSync(root, { recursive: true, force: true });
});

/** Create a session dir containing a file with the known secret bytes. */
function makeSession(name: string): string {
  const dir = join(root, name);
  mkdirSync(dir, { recursive: true });
  writeFileSync(join(dir, "secret.txt"), SECRET);
  // a nested file too, to prove recursion
  mkdirSync(join(dir, "nested"), { recursive: true });
  writeFileSync(join(dir, "nested", "report.json"), SECRET + "-nested");
  return dir;
}

describe("wipeSessionDir", () => {
  it("overwrites data BEFORE unlink (a shred, not a plain rm)", () => {
    const dir = makeSession("overwrite-first");
    const file = join(dir, "secret.txt");

    // shredFile overwrites in place but does NOT unlink — so we can read the
    // bytes back and prove the original content is gone while the name persists.
    const written = shredFile(file, 3);
    expect(written).toBeGreaterThan(0);

    // The name still exists (shredFile does not unlink)...
    expect(existsSync(file)).toBe(true);
    // ...but the original secret bytes are no longer present (3 random passes).
    const after = readFileSync(file, "utf8");
    expect(after).not.toContain(SECRET);
    expect(after).not.toEqual(SECRET);
  });

  it("a full wipe removes every file and the directory itself", async () => {
    const dir = makeSession("full-wipe");
    const manifest = await wipeSessionDir(dir, { sessionRoot: dir });

    expect(manifest.error).toBeUndefined();
    expect(manifest.files.length).toBe(2); // secret.txt + nested/report.json
    expect(manifest.totalBytes).toBeGreaterThan(0);

    // The files are gone.
    expect(existsSync(join(dir, "secret.txt"))).toBe(false);
    expect(existsSync(join(dir, "nested", "report.json"))).toBe(false);
    // The directory tree is removed.
    expect(existsSync(dir)).toBe(false);

    // Every entry was overwritten (not skipped) and unlinked.
    for (const f of manifest.files) {
      expect(f.passes).toBe(3);
      expect(f.bytesOverwritten).toBeGreaterThan(0);
      expect(f.status).toBe("overwritten");
    }
  });

  it("refuses a target that resolves outside the session root (path traversal)", async () => {
    const root2 = makeSession("traversal-root");
    // `../../etc` resolves to something outside root2.
    const evil = join(root2, "..", "..", "etc");

    await expect(
      wipeSessionDir(evil, { sessionRoot: root2 })
    ).rejects.toThrow(WipeRefusalError);

    // The root2 dir (and its files) must be untouched.
    expect(existsSync(root2)).toBe(true);
    expect(existsSync(join(root2, "secret.txt"))).toBe(true);
  });

  it("--dry-run reports what would be wiped but deletes nothing", async () => {
    const dir = makeSession("dry-run");
    const manifest = await wipeSessionDir(dir, { sessionRoot: dir, dryRun: true });

    expect(manifest.dryRun).toBe(true);
    expect(manifest.error).toBeUndefined();
    expect(manifest.files.length).toBe(2);
    for (const f of manifest.files) {
      expect(f.status).toBe("dry-run");
      expect(f.passes).toBe(0);
      expect(f.bytesOverwritten).toBe(0);
    }

    // Nothing was overwritten or deleted: files still exist with their secret.
    expect(existsSync(dir)).toBe(true);
    expect(readFileSync(join(dir, "secret.txt"), "utf8")).toContain(SECRET);
    expect(readFileSync(join(dir, "nested", "report.json"), "utf8")).toContain(SECRET);
  });

  it("reports an error (does not throw) when the target does not exist", async () => {
    const missing = join(root, "does-not-exist");
    const manifest = await wipeSessionDir(missing, { sessionRoot: missing });
    expect(manifest.error).toBeDefined();
    expect(manifest.files.length).toBe(0);
  });
});
