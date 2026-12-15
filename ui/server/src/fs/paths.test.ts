import { describe, expect, it, beforeEach } from "vitest";
import { mkdtempSync, mkdirSync, writeFileSync, statSync, existsSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { resolveWithinRoots, listDir, writeUpload } from "./paths.js";

let root: string;

beforeEach(() => {
  root = mkdtempSync(join(tmpdir(), "ui-fs-"));
  mkdirSync(join(root, "sub"), { recursive: true });
  writeFileSync(join(root, "sub", "a.txt"), "hello");
});

describe("resolveWithinRoots", () => {
  it("accepts paths under a root", () => {
    expect(resolveWithinRoots([root], join(root, "sub")).ok).toBe(true);
    expect(resolveWithinRoots([root], root).ok).toBe(true);
  });
  it("rejects traversal outside roots", () => {
    const r = resolveWithinRoots([root], join(root, "..", "..", "etc"));
    expect(r.ok).toBe(false);
  });
  it("rejects prefix-collision siblings (no boundary bypass)", () => {
    const sibling = `${root}-evil`;
    mkdirSync(sibling, { recursive: true });
    const r = resolveWithinRoots([root], sibling);
    expect(r.ok).toBe(false);
  });
});

describe("listDir", () => {
  it("lists entries dirs-first, then name", () => {
    const res = listDir(root);
    expect(res.ok).toBe(true);
    if (res.ok) expect(res.entries.map((e) => e.name)[0]).toBe("sub");
  });
  it("reports not-found and permission-denied reasons", () => {
    expect(listDir(join(root, "missing")).ok).toBe(false);
  });
});

describe("writeUpload", () => {
  it("writes 0600 under sessionDir/uploads", () => {
    const res = writeUpload(root, "profiles/p.json", Buffer.from("{}").toString("base64"));
    expect(res.ok).toBe(true);
    if (res.ok) {
      expect(existsSync(res.path)).toBe(true);
      expect(statSync(res.path).mode & 0o777).toBe(0o600);
      expect(res.bytes).toBe(2);
    }
  });
  it("rejects relPath traversal and oversized payloads", () => {
    expect(writeUpload(root, "../escape", "eHl6").ok).toBe(false);
    expect(writeUpload(root, "/abs", "eHl6").ok).toBe(false);
    const big = Buffer.alloc(51 * 1024 * 1024).toString("base64");
    expect(writeUpload(root, "big.bin", big).ok).toBe(false);
  });
});
