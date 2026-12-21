import { homedir, tmpdir } from "node:os";
import { resolve } from "node:path";
import { generateToken } from "./guard.js";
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
  // An empty UI_TOKEN is "unset", never "no auth": auth can only be switched off in code with token: null.
  const envToken = env.UI_TOKEN !== undefined && env.UI_TOKEN !== "" ? env.UI_TOKEN : undefined;
  const token = overrides.token === null ? null : (overrides.token ?? envToken ?? generateToken());
  const envHosts = (env.UI_ALLOWED_HOSTS ?? "").split(",").map((h) => h.trim()).filter((h) => h.length > 0);
  return {
    port: overrides.port ?? (env.UI_PORT !== undefined ? Number(env.UI_PORT) : DEFAULT_PORT),
    host: overrides.host ?? env.UI_HOST ?? DEFAULT_HOST,
    sessionDir: resolve(overrides.sessionDir ?? env.UI_SESSION_DIR ?? resolve(process.cwd(), ".ui-session")),
    allowedRoots,
    token,
    tokenGenerated: token !== null && overrides.token === undefined && envToken === undefined,
    injectToken: overrides.injectToken ?? env.UI_INJECT_TOKEN === "1",
    allowedHosts: overrides.allowedHosts ?? (envHosts.length > 0 ? envHosts : undefined),
    bridgeToken: overrides.bridgeToken ?? (env.AGENT_OPS_TOKEN !== undefined && env.AGENT_OPS_TOKEN !== "" ? env.AGENT_OPS_TOKEN : undefined),
    clientDir: resolve(overrides.clientDir ?? env.UI_CLIENT_DIR ?? resolve(process.cwd(), "ui/client/dist")),
    syncTimeoutMs:
      overrides.syncTimeoutMs ??
      (Number.isFinite(timeoutEnv) && timeoutEnv > 0 ? timeoutEnv : DEFAULT_SYNC_TIMEOUT_MS),
  };
}
