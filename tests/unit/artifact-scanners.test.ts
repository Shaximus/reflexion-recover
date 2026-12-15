// Tests for the artifact scanners (task F / deliverable F): the five
// sub-scanners (browser, clipboard, shell, exports, notes), the detection
// heuristics, the orchestrator (scanArtifacts) and the CLI command
// (runArtifacts), including the secrets-handling invariants.
//
// OFFLINE ONLY. Fixtures are synthesized per test into mkdtemp dirs:
//   - browser: a handcrafted LevelDB *.log WAL (exact-offset assertions) AND a
//     real LevelDB written via classic-level (the dep is present and its
//     native bindings load on this Node — verified before writing this file);
//   - clipboard: clipman JSON + a REAL SQLite file created via the sqlite3 CLI
//     (better-sqlite3's bindings are compiled for a different Node ABI on this
//     machine — the sanctioned failure — so the scanner's raw-scan fallback is
//     what runs here; the structured path is documented, not asserted);
//   - shell: bash / zsh (extended `: epoch:duration;` prefix) / fish history;
//   - exports: Bitwarden JSON + CSV, KeePassXC CSV, 1Password CSV, KeePass HTML;
//   - notes: a REAL SQLite file with a notes table (sqlite3 CLI).
//
// Oracle values (same as tests/unit/forensic-scanner.test.ts):
//   ORACLE_12 — checksum-valid 12-word BIP-39 phrase
//   WIF_COMPRESSED — well-known key=1 mainnet WIF (52 chars, valid)

import { describe, it, expect } from "vitest";
import { execFileSync } from "node:child_process";
import { createRequire } from "node:module";
import {
  existsSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  readdirSync,
  rmSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { Writable } from "node:stream";

import { detectFileType, scanArtifacts } from "../../src/artifacts/index.js";
import type { ArtifactHit } from "../../src/artifacts/index.js";
import { runArtifacts } from "../../src/cli/commands/artifacts.js";
import { createContext } from "../../src/cli/context.js";

const ORACLE_12 =
  "fortune balcony kiss bottom dream obey repair legal actress hurdle offer dry";
const WIF_COMPRESSED = "KwDiBf89QgGbjEhKnhXJuH7LrciVrZi3qYjgd9M7rFU73sVHnoWn";

// NOTE: mkdtemp prefixes below deliberately avoid the strings "clip"/"copyq" —
// a clipboard-ish ANCESTOR directory name flips detection to "clipboard"
// (detect.ts rule 2), which would corrupt unrelated fixtures.

function makeDir(prefix: string): string {
  return mkdtempSync(join(tmpdir(), prefix));
}

function writeFile(path: string, content: string | Buffer): void {
  mkdirSync(join(path, ".."), { recursive: true });
  writeFileSync(path, content);
}

/** Create a real SQLite file via the sqlite3 CLI (better-sqlite3 bindings are ABI-mismatched here). */
function makeSqlite(path: string, sql: string[]): void {
  mkdirSync(join(path, ".."), { recursive: true });
  execFileSync("sqlite3", [path, sql.join("\n")]);
}

/** Recursively collect every .txt file under `dir`. */
function findTxtFiles(dir: string): string[] {
  const out: string[] = [];
  if (!existsSync(dir)) return out;
  for (const ent of readdirSync(dir, { withFileTypes: true })) {
    const full = join(dir, ent.name);
    if (ent.isDirectory()) out.push(...findTxtFiles(full));
    else if (ent.name.endsWith(".txt")) out.push(full);
  }
  return out;
}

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

function readLog(path: string): string {
  try {
    return readFileSync(path, "utf8");
  } catch {
    return "";
  }
}

function mnemonicHit(hits: ArtifactHit[]): Extract<ArtifactHit, { kind: "mnemonic" }> {
  const hit = hits.find((h): h is Extract<ArtifactHit, { kind: "mnemonic" }> => h.kind === "mnemonic");
  expect(hit).toBeDefined();
  return hit as Extract<ArtifactHit, { kind: "mnemonic" }>;
}

function keyHit(hits: ArtifactHit[]): Extract<ArtifactHit, { kind: "key" }> {
  const hit = hits.find((h): h is Extract<ArtifactHit, { kind: "key" }> => h.kind === "key");
  expect(hit).toBeDefined();
  return hit as Extract<ArtifactHit, { kind: "key" }>;
}

describe("artifact detection heuristics", () => {
  it("detects shell / clipboard / notes / exports / unknown from name+content", () => {
    const head = (s: string): Buffer => Buffer.from(s, "utf8");
    expect(detectFileType("/home/u/.bash_history", head("echo hi"))).toBe("shell");
    expect(detectFileType("/home/u/.local/share/clipman.json", head("[]"))).toBe("clipboard");
    expect(detectFileType("/home/u/.local/share/CopyQ/history.sqlite", head("SQLite format 3\0"))).toBe("clipboard");
    expect(detectFileType("/home/u/Library/Group Containers/x/NoteStore.sqlite", head("SQLite format 3\0"))).toBe("notes");
    expect(detectFileType("/home/u/bitwarden.json", head('{"encryptedItems":[]}'))).toBe("exports");
    expect(
      detectFileType("/home/u/bw.csv", head('folder,favorite,type,name,notes,login_username,login_password\n'))
    ).toBe("exports");
    expect(
      detectFileType("/home/u/keepass.csv", head('Group,Title,Username,Password,URL,Comments\n'))
    ).toBe("exports");
    expect(
      detectFileType("/home/u/onepassword.csv", head('title,username,password,notes\n'))
    ).toBe("exports");
    expect(
      detectFileType("/home/u/keepass.html", head("<html>\n<body><table><td>x</td>"))
    ).toBe("exports");
    expect(detectFileType("/home/u/notes.txt", head("just some text"))).toBe("unknown");
  });
});

describe("browser sub-scanner (Chromium LevelDB)", () => {
  it("1) finds a handcrafted .log WAL phrase at the exact file/offset in a fake profile", async () => {
    const dir = makeDir("f-br-");
    const ldb = join(dir, "userdata", "Default", "Local Storage", "leveldb");
    writeFile(join(ldb, "CURRENT"), "");
    writeFile(join(ldb, "LOCK"), "");
    const prefix = Buffer.from("leveldb-wal-junk\0\0", "utf8");
    const logPath = join(ldb, "000003.log");
    writeFileSync(logPath, Buffer.concat([prefix, Buffer.from(`vault data: ${ORACLE_12}`, "utf8")]));

    const report = await scanArtifacts([join(dir, "userdata")]);

    const hit = mnemonicHit(report.hits);
    expect(hit.artifactType).toBe("browser");
    expect(hit.phrase).toBe(ORACLE_12);
    expect(hit.wordCount).toBe(12);
    expect(hit.checksumValid).toBe(true);
    expect(hit.sourcePath).toBe(logPath);
    expect(hit.offset).toBe(prefix.length + Buffer.byteLength("vault data: ", "utf8"));
    expect(hit.location).toContain("offset");
    rmSync(dir, { recursive: true, force: true });
  });

  it("2) finds a phrase in a REAL classic-level LevelDB (open/put/close fixture)", async () => {
    const dir = makeDir("f-br2-");
    const ldb = join(dir, "userdata2", "Default", "Local Storage", "leveldb");
    const req = createRequire(import.meta.url);
    const { ClassicLevel } = req("classic-level") as {
      ClassicLevel: new (p: string) => {
        open(): Promise<void>;
        put(k: string, v: Buffer): Promise<void>;
        close(): Promise<void>;
      };
    };
    const db = new ClassicLevel(ldb);
    await db.open();
    await db.put("vault/0", Buffer.from(JSON.stringify({ vault: { seed: ORACLE_12 } }), "utf8"));
    await db.close();

    const report = await scanArtifacts([join(dir, "userdata2")]);

    const hit = report.hits.find(
      (h): h is Extract<ArtifactHit, { kind: "mnemonic" }> =>
        h.kind === "mnemonic" && h.phrase === ORACLE_12
    );
    expect(hit).toBeDefined();
    expect(hit!.artifactType).toBe("browser");
    expect(hit!.checksumValid).toBe(true);
    // Found either by the raw pass (file/offset) or the structured pass
    // (leveldb key location) — both name the store.
    expect(hit!.sourcePath).toContain("leveldb");
    rmSync(dir, { recursive: true, force: true });
  });

  it("3) enumerates Local Extension Settings dirs (MetaMask id) and finds a WIF key", async () => {
    const dir = makeDir("f-br3-");
    const extLdb = join(
      dir,
      "userdata3",
      "Profile 1",
      "Local Extension Settings",
      "nkbihfbeogaeaoehlefnkodbefgpgknn"
    );
    writeFile(join(extLdb, "CURRENT"), "");
    writeFile(join(extLdb, "LOCK"), "");
    writeFile(join(extLdb, "000003.log"), `{"data":"${WIF_COMPRESSED}"}`);

    const report = await scanArtifacts([join(dir, "userdata3")]);

    const hit = keyHit(report.hits);
    expect(hit.artifactType).toBe("browser");
    expect(hit.format).toBe("wif");
    expect(hit.key).toBe(WIF_COMPRESSED);
    expect(hit.valid).toBe(true);
    expect(hit.sourcePath).toContain("nkbihfbeogaeaoehlefnkodbefgpgknn");
    rmSync(dir, { recursive: true, force: true });
  });

  it("4) scans an IndexedDB leveldb store", async () => {
    const dir = makeDir("f-br4-");
    const idb = join(dir, "userdata4", "Default", "IndexedDB", "https_example_com_0.indexeddb.leveldb");
    writeFile(join(idb, "CURRENT"), "");
    writeFile(join(idb, "LOCK"), "");
    writeFile(join(idb, "000003.log"), `cached phrase: ${ORACLE_12}`);

    const report = await scanArtifacts([join(dir, "userdata4")]);

    const hit = mnemonicHit(report.hits);
    expect(hit.artifactType).toBe("browser");
    expect(hit.phrase).toBe(ORACLE_12);
    expect(hit.sourcePath).toContain("IndexedDB");
    rmSync(dir, { recursive: true, force: true });
  });
});

describe("clipboard sub-scanner", () => {
  it("5) clipman JSON: phrase in a history entry, location names the leaf", async () => {
    const dir = makeDir("f-cb-");
    const clipmanPath = join(dir, ".local", "share", "clipman.json");
    writeFile(
      clipmanPath,
      JSON.stringify([{ content: "just text" }, { content: `seed: ${ORACLE_12}` }])
    );

    const report = await scanArtifacts([clipmanPath]);

    const hit = mnemonicHit(report.hits);
    expect(hit.artifactType).toBe("clipboard");
    expect(hit.phrase).toBe(ORACLE_12);
    expect(hit.sourcePath).toBe(clipmanPath);
    expect(hit.location).toContain("content");
    rmSync(dir, { recursive: true, force: true });
  });

  it("6) clipman-primary JSON: WIF key hit", async () => {
    const dir = makeDir("f-cb2-");
    const primaryPath = join(dir, ".local", "share", "clipman-primary.json");
    writeFile(primaryPath, JSON.stringify([WIF_COMPRESSED]));

    const report = await scanArtifacts([primaryPath]);

    const hit = keyHit(report.hits);
    expect(hit.artifactType).toBe("clipboard");
    expect(hit.format).toBe("wif");
    expect(hit.key).toBe(WIF_COMPRESSED);
    expect(hit.valid).toBe(true);
    rmSync(dir, { recursive: true, force: true });
  });

  it("7) CopyQ SQLite: phrase found (raw-scan fallback on this Node ABI)", async () => {
    const dir = makeDir("f-cb3-");
    const dbPath = join(dir, "CopyQ", "history.sqlite");
    makeSqlite(dbPath, [
      "CREATE TABLE History (id INTEGER PRIMARY KEY, data TEXT);",
      `INSERT INTO History VALUES (1, 'pasted seed: ${ORACLE_12}');`,
    ]);

    const report = await scanArtifacts([dbPath]);

    const hit = mnemonicHit(report.hits);
    expect(hit.artifactType).toBe("clipboard");
    expect(hit.phrase).toBe(ORACLE_12);
    // Location is either the raw-scan offset (better-sqlite3 ABI mismatch on
    // this machine) or the structured table/row/column location (on a Node
    // whose ABI matches the compiled bindings) — both are acceptable.
    expect(hit.location).toMatch(/offset|table/);
    rmSync(dir, { recursive: true, force: true });
  });
});

describe("shell sub-scanner", () => {
  it("8) bash_history: phrase reported at the right line number", async () => {
    const dir = makeDir("f-sh-");
    const histPath = join(dir, ".bash_history");
    writeFile(histPath, `echo one\necho "${ORACLE_12}" > seed.txt\nls -la\n`);

    const report = await scanArtifacts([histPath]);

    const hit = mnemonicHit(report.hits);
    expect(hit.artifactType).toBe("shell");
    expect(hit.phrase).toBe(ORACLE_12);
    expect(hit.location).toBe("line 2");
    rmSync(dir, { recursive: true, force: true });
  });

  it("9) zsh_history with `: <epoch>:<duration>;` prefix is still detected (raw match)", async () => {
    const dir = makeDir("f-sh2-");
    const histPath = join(dir, ".zsh_history");
    writeFile(histPath, `: 1700000000:0;echo "${ORACLE_12}"\n`);

    const report = await scanArtifacts([histPath]);

    const hit = mnemonicHit(report.hits);
    expect(hit.artifactType).toBe("shell");
    expect(hit.phrase).toBe(ORACLE_12);
    expect(hit.location).toBe("line 1");
    rmSync(dir, { recursive: true, force: true });
  });

  it("10) fish_history YAML `cmd:` line is detected", async () => {
    const dir = makeDir("f-sh3-");
    const histPath = join(dir, "fish_history");
    writeFile(histPath, `- cmd: echo "${ORACLE_12}"\n  when: 1700000000\n`);

    const report = await scanArtifacts([histPath]);

    const hit = mnemonicHit(report.hits);
    expect(hit.artifactType).toBe("shell");
    expect(hit.phrase).toBe(ORACLE_12);
    expect(hit.location).toBe("line 1");
    rmSync(dir, { recursive: true, force: true });
  });
});

describe("exports sub-scanner", () => {
  it("11) Bitwarden JSON: phrase in the notes field, location is the JSON path", async () => {
    const dir = makeDir("f-ex-");
    const jsonPath = join(dir, "bitwarden.json");
    writeFile(
      jsonPath,
      JSON.stringify({
        encryptedItems: [
          { id: "a", secureNote: null, notes: `seed phrase: ${ORACLE_12}` },
          { id: "b", name: "other item" },
        ],
      })
    );

    const report = await scanArtifacts([jsonPath]);

    const hit = mnemonicHit(report.hits);
    expect(hit.artifactType).toBe("exports");
    expect(hit.phrase).toBe(ORACLE_12);
    expect(hit.location).toContain("encryptedItems[0].notes");
    rmSync(dir, { recursive: true, force: true });
  });

  it("12) Bitwarden CSV: phrase in notes cell + WIF in login_password cell", async () => {
    const dir = makeDir("f-ex2-");
    const csvPath = join(dir, "bitwarden.csv");
    writeFile(
      csvPath,
      [
        'folder,favorite,type,name,notes,fields,creationTime,revisionDate,login_uri,login_username,login_password,login_totp',
        `,,"login",example,my seed ${ORACLE_12},,2026-01-01T00:00:00.000Z,2026-01-01T00:00:00.000Z,https://example.com,user@example.com,${WIF_COMPRESSED},`,
        "",
      ].join("\n")
    );

    const report = await scanArtifacts([csvPath]);

    expect(report.hits).toHaveLength(2);
    const mHit = mnemonicHit(report.hits);
    expect(mHit.artifactType).toBe("exports");
    expect(mHit.phrase).toBe(ORACLE_12);
    expect(mHit.location).toContain('row 1 column "notes"');
    const kHit = keyHit(report.hits);
    expect(kHit.format).toBe("wif");
    expect(kHit.key).toBe(WIF_COMPRESSED);
    expect(kHit.location).toContain('row 1 column "login_password"');
    rmSync(dir, { recursive: true, force: true });
  });

  it("13) KeePassXC CSV: WIF in the Password cell", async () => {
    const dir = makeDir("f-ex3-");
    const csvPath = join(dir, "keepassxc.csv");
    writeFile(
      csvPath,
      [
        "Group,Title,Username,Password,URL,Comments",
        `Wallet,BTC,,${WIF_COMPRESSED},,backup key`,
        "",
      ].join("\n")
    );

    const report = await scanArtifacts([csvPath]);

    const hit = keyHit(report.hits);
    expect(hit.artifactType).toBe("exports");
    expect(hit.key).toBe(WIF_COMPRESSED);
    expect(hit.valid).toBe(true);
    expect(hit.location).toContain('row 1 column "Password"');
    rmSync(dir, { recursive: true, force: true });
  });

  it("14) 1Password CSV: phrase in the notes cell", async () => {
    const dir = makeDir("f-ex4-");
    const csvPath = join(dir, "onepassword.csv");
    writeFile(
      csvPath,
      ["title,username,password,notes", `BTC wallet,user,s3cret,seed ${ORACLE_12}`, ""].join("\n")
    );

    const report = await scanArtifacts([csvPath]);

    const hit = mnemonicHit(report.hits);
    expect(hit.artifactType).toBe("exports");
    expect(hit.phrase).toBe(ORACLE_12);
    expect(hit.location).toContain('row 1 column "notes"');
    rmSync(dir, { recursive: true, force: true });
  });

  it("15) KeePass HTML export: phrase found by raw scan", async () => {
    const dir = makeDir("f-ex5-");
    const htmlPath = join(dir, "keepass.html");
    writeFile(
      htmlPath,
      [
        "<html>",
        "<body>",
        "<table>",
        "<tr><td>Title</td><td>BTC wallet</td></tr>",
        `<tr><td>Notes</td><td>seed ${ORACLE_12}</td></tr>`,
        "</table>",
        "</body>",
        "</html>",
        "",
      ].join("\n")
    );

    const report = await scanArtifacts([htmlPath]);

    const hit = mnemonicHit(report.hits);
    expect(hit.artifactType).toBe("exports");
    expect(hit.phrase).toBe(ORACLE_12);
    expect(hit.location).toContain("offset");
    rmSync(dir, { recursive: true, force: true });
  });
});

describe("notes sub-scanner", () => {
  it("16) Apple-Notes-style SQLite: phrase in a notes table, type notes", async () => {
    const dir = makeDir("f-nt-");
    const dbPath = join(dir, "NoteStore.sqlite");
    makeSqlite(dbPath, [
      "CREATE TABLE notes (id INTEGER PRIMARY KEY, body TEXT);",
      `INSERT INTO notes VALUES (1, 'my seed: ${ORACLE_12}');`,
    ]);

    const report = await scanArtifacts([dbPath]);

    const hit = mnemonicHit(report.hits);
    expect(hit.artifactType).toBe("notes");
    expect(hit.phrase).toBe(ORACLE_12);
    expect(hit.sourcePath).toBe(dbPath);
    expect(hit.location).toContain("offset");
    rmSync(dir, { recursive: true, force: true });
  });
});

describe("orchestrator + CLI (runArtifacts)", () => {
  it("17) generic directory walk over a fake home finds shell + clipboard + exports hits", async () => {
    const home = makeDir("f-home-");
    writeFile(join(home, ".bash_history"), `echo "${ORACLE_12}"\n`);
    writeFile(
      join(home, ".local", "share", "clipman.json"),
      JSON.stringify([{ content: WIF_COMPRESSED }])
    );
    writeFile(
      join(home, "exports", "bitwarden.csv"),
      [
        'folder,favorite,type,name,notes,login_username,login_password',
        `,,"login",x,seed ${ORACLE_12},u@e.com,`,
        "",
      ].join("\n")
    );

    const report = await scanArtifacts([home]);

    const types = new Set(report.hits.map((h) => h.artifactType));
    expect(types.has("shell")).toBe(true);
    expect(types.has("clipboard")).toBe(true);
    expect(types.has("exports")).toBe(true);
    expect(mnemonicHit(report.hits.filter((h) => h.artifactType === "shell")).phrase).toBe(ORACLE_12);
    expect(keyHit(report.hits.filter((h) => h.artifactType === "clipboard")).key).toBe(WIF_COMPRESSED);
    expect(mnemonicHit(report.hits.filter((h) => h.artifactType === "exports")).phrase).toBe(ORACLE_12);
    rmSync(home, { recursive: true, force: true });
  });

  it("18) missing path, --type mismatch and invalid --type become skips / errors, never crashes", async () => {
    const dir = makeDir("f-mix-");
    const histPath = join(dir, ".bash_history");
    writeFile(histPath, `echo "${ORACLE_12}"\n`);

    // Missing path.
    const missing = await scanArtifacts([join(dir, "nope")]);
    expect(missing.hits).toHaveLength(0);
    expect(missing.skipped).toHaveLength(1);
    expect(missing.skipped[0]!.reason).toBe("path does not exist");

    // --type filter mismatch.
    const filtered = await scanArtifacts([histPath], { type: "browser" });
    expect(filtered.hits).toHaveLength(0);
    expect(filtered.skipped[0]!.reason).toContain("filtered to");

    // Matching filter passes.
    const pass = await scanArtifacts([histPath], { type: "shell" });
    expect(pass.hits).toHaveLength(1);

    // Invalid filter through the CLI layer.
    const sink = makeSink();
    const ctx = createContext({ verbose: true }, sink.out);
    const result = await runArtifacts({ paths: [histPath], type: "bogus", ctx });
    expect(result.ok).toBe(false);
    expect(result.message).toContain("invalid --type");
    rmSync(dir, { recursive: true, force: true });
  });

  it("19) unknown file gets a generic raw scan (type unknown); a specific --type skips it", async () => {
    const dir = makeDir("f-unk-");
    const txtPath = join(dir, "mystery.txt");
    writeFile(txtPath, `random note: ${ORACLE_12}\n`);

    const all = await scanArtifacts([txtPath]);
    const hit = mnemonicHit(all.hits);
    expect(hit.artifactType).toBe("unknown");
    expect(hit.phrase).toBe(ORACLE_12);

    const filtered = await scanArtifacts([txtPath], { type: "shell" });
    expect(filtered.hits).toHaveLength(0);
    expect(filtered.skipped[0]!.reason).toContain("filtered to");
    rmSync(dir, { recursive: true, force: true });
  });

  it("20) runArtifacts with --output-dir: secret file written, warning printed, secrets never logged", async () => {
    const dir = makeDir("f-out-");
    const clipmanPath = join(dir, ".local", "share", "clipman.json");
    writeFile(clipmanPath, JSON.stringify([{ content: `seed: ${ORACLE_12}` }]));
    const outputDir = join(dir, "out");
    const logFile = join(dir, "run.log");

    const sink = makeSink();
    const ctx = createContext({ verbose: true, logFile }, sink.out);
    const result = await runArtifacts({
      paths: [clipmanPath],
      type: "all",
      outputDir,
      ctx,
    });

    expect(result.ok).toBe(true);
    expect(result.hitCount).toBe(1);

    // The secret file exists under <outputDir>/<artifactType>/ with the bare phrase.
    const txtFiles = findTxtFiles(outputDir);
    expect(txtFiles).toHaveLength(1);
    expect(txtFiles[0]).toContain(join("clipboard"));
    expect(readFileSync(txtFiles[0]!, "utf8")).toBe(ORACLE_12);

    // Terminal: warning + hit location, but NOT the phrase itself.
    expect(sink.text()).toContain("⚠ Output directory contains recovered secrets");
    expect(sink.text()).not.toContain(ORACLE_12);
    // Log file: no secret, no phrase.
    const log = readLog(logFile);
    expect(log).not.toContain(ORACLE_12);
    expect(log).toContain("artifacts");
    rmSync(dir, { recursive: true, force: true });
  });

  it("21) runArtifacts without --output-dir: secrets print to the terminal ONLY (reportSecret)", async () => {
    const dir = makeDir("f-out2-");
    const clipmanPath = join(dir, ".local", "share", "clipman.json");
    writeFile(clipmanPath, JSON.stringify([{ content: `seed: ${ORACLE_12}` }]));
    const logFile = join(dir, "run.log");

    const sink = makeSink();
    const ctx = createContext({ verbose: true, logFile }, sink.out);
    const result = await runArtifacts({ paths: [clipmanPath], type: "all", ctx });

    expect(result.ok).toBe(true);
    expect(result.hitCount).toBe(1);
    expect(sink.text()).toContain(ORACLE_12); // terminal-only secret
    expect(readLog(logFile)).not.toContain(ORACLE_12); // never the log
    rmSync(dir, { recursive: true, force: true });
  });
});
