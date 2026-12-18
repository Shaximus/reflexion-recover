import { describe, it, expect, beforeEach } from "vitest";
import { mkdtempSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { openStore } from "../../src/agent-ops/store.js";
import { createTerminalManager } from "../../src/agent-ops/terminal.js";

class FakePty {
  written: string[] = [];
  dataCb?: (d: string) => void;
  write(d: string) { this.written.push(d); }
  resize() {}
  onData(cb: (d: string) => void) { this.dataCb = cb; }
  onExit() {}
  kill() {}
}
describe("terminal manager", () => {
  let store: ReturnType<typeof openStore>;
  beforeEach(() => { store = openStore(join(mkdtempSync(join(tmpdir(), "tm-")), "t.db")); });
  it("input reaches the pty and output is persisted and replayed", () => {
    const pty = new FakePty();
    const mgr = createTerminalManager({ store, adapterFactory: () => pty });
    const term = mgr.open("sess1", 80, 24);
    term.input("ls\n");
    expect(pty.written).toContain("ls\n");
    pty.dataCb?.("total 0\r\n");
    const got: string[] = [];
    term.attach({ send: (d) => got.push(d) });
    expect(got.join("")).toContain("total 0");
  });
  it("reconnect replays persisted scrollback", () => {
    const pty = new FakePty();
    const mgr = createTerminalManager({ store, adapterFactory: () => pty });
    const term = mgr.open("sess2", 80, 24);
    term.attach({ send: () => {} });
    pty.dataCb?.("hello\r\n");
    const term2 = mgr.open("sess2", 80, 24);
    const got: string[] = [];
    term2.attach({ send: (d) => got.push(d) });
    expect(got.join("")).toContain("hello");
  });
});