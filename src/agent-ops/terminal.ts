import { createRequire } from "node:module";
import type { Store } from "./store.js";

const require = createRequire(import.meta.url);

export interface PtyProcess {
  write(data: string): void;
  resize(cols: number, rows: number): void;
  onData(cb: (data: string) => void): void;
  onExit(cb: (code: number) => void): void;
  kill(): void;
}
export interface PtyAdapter {
  spawn(shell: string, cols: number, rows: number): PtyProcess;
}
export interface TerminalSink { send(data: string): void; }
export interface TerminalHandle {
  attach(sink: TerminalSink): void;
  input(data: string): void;
  resize(cols: number, rows: number): void;
  detachAll(): void;
}

interface NodePtyModule {
  spawn(file: string, args: string[], opts: { name: string; cols: number; rows: number; cwd: string }): {
    write(data: string): void;
    resize(cols: number, rows: number): void;
    onData(cb: (data: string) => void): void;
    onExit(cb: (e: { exitCode: number }) => void): void;
    kill(): void;
  };
}

export const nodePtyAdapter: PtyAdapter = {
  spawn(shell, cols, rows) {
    const pty = require("node-pty") as NodePtyModule;
    const proc = pty.spawn(shell, [], { name: "xterm-256color", cols, rows, cwd: process.env.HOME ?? "/" });
    return {
      write: (d: string) => proc.write(d),
      resize: (c: number, r: number) => proc.resize(c, r),
      onData: (cb: (d: string) => void) => proc.onData(cb),
      onExit: (cb: (code: number) => void) => proc.onExit(({ exitCode }) => cb(exitCode)),
      kill: () => proc.kill(),
    };
  },
};

export function createTerminalManager(opts: { store: Store; adapterFactory: (shell: string, cols: number, rows: number) => PtyProcess; shell?: string }): { open(sessionId: string, cols: number, rows: number): TerminalHandle } {
  const shell = opts.shell ?? "/bin/bash";
  const live = new Map<string, { pty: PtyProcess; sinks: Set<TerminalSink> }>();
  return {
    open(sessionId, cols, rows) {
      const now = new Date().toISOString();
      if (!live.has(sessionId)) opts.store.insertSession({ id: sessionId, created_at: now, last_active: now });
      else opts.store.touchSession(sessionId);
      let entry = live.get(sessionId);
      if (entry === undefined) {
        const pty = opts.adapterFactory(shell, cols, rows);
        entry = { pty, sinks: new Set() };
        live.set(sessionId, entry);
        pty.onData((data) => {
          opts.store.appendTerm(sessionId, new Date().toISOString(), data);
          for (const s of entry!.sinks) s.send(data);
        });
        pty.onExit(() => { live.delete(sessionId); });
      }
      const handle: TerminalHandle = {
        attach(sink) { entry!.sinks.add(sink); for (const row of opts.store.replayTerm(sessionId, 0)) sink.send(row.chunk); },
        input(data) { entry!.pty.write(data); },
        resize(c, r) { entry!.pty.resize(c, r); },
        detachAll() { entry!.sinks.clear(); },
      };
      return handle;
    },
  };
}