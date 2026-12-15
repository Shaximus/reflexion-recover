import { homedir, tmpdir } from "node:os";
import { resolve } from "node:path";
import { DEFAULT_SYNC_TIMEOUT_MS } from "./timeout.js";
import type { UiConfig } from "./types.js";

const DEFAULT_PORT = 4310;
const DEFAULT_HOST = "127.0.0.1";

export function loadConfig(overrides: Partial<UiConfig> = {}): UiConfig {
  const env = process.env;
  // SYNC_TIMEOUT_MS accepts a positive finite number only — unset, garbage,
  // zero or negative all fall through to the default (no NaN in the config).
  const timeoutEnv = Number(env.SYNC_TIMEOUT_MS);
  const allowedRoots =
    overrides.allowedRoots ??
    (env.UI_ALLOWED_ROOTS !== undefined
      ? env.UI_ALLOWED_ROOTS.split(":").filter((s) => s.length > 0).map((p) => resolve(p))
      : [homedir(), tmpdir()].map((p) => resolve(p)));
  return {
    port: overrides.port ?? (env.UI_PORT !== undefined ? Number(env.UI_PORT) : DEFAULT_PORT),
    host: overrides.host ?? env.UI_HOST ?? DEFAULT_HOST,
    sessionDir: resolve(overrides.sessionDir ?? env.UI_SESSION_DIR ?? resolve(process.cwd(), ".ui-session")),
    allowedRoots,
    token: overrides.token ?? env.UI_TOKEN,
    clientDir: resolve(overrides.clientDir ?? env.UI_CLIENT_DIR ?? resolve(process.cwd(), "ui/client/dist")),
    syncTimeoutMs:
      overrides.syncTimeoutMs ??
      (Number.isFinite(timeoutEnv) && timeoutEnv > 0 ? timeoutEnv : DEFAULT_SYNC_TIMEOUT_MS),
  };
}
