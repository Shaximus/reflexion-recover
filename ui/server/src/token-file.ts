import { chmodSync, mkdirSync, renameSync, writeFileSync } from "node:fs";
import { homedir } from "node:os";
import { join } from "node:path";

export function defaultTokenDir(): string {
  return join(homedir(), ".reflexion-recover");
}

/**
 * Publish the per-boot token for local tooling (agents, scripts) at <dir>/ui-token.
 * Directory 0700, file 0600, replaced atomically so a reader never sees a half-written secret.
 */
export function writeTokenFile(token: string, dir: string = defaultTokenDir()): string {
  mkdirSync(dir, { recursive: true, mode: 0o700 });
  chmodSync(dir, 0o700);
  const path = join(dir, "ui-token");
  const tmp = `${path}.${process.pid}.tmp`;
  writeFileSync(tmp, `${token}\n`, { mode: 0o600 });
  chmodSync(tmp, 0o600);
  renameSync(tmp, path);
  return path;
}
