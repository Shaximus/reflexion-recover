// Mirrors the server's JobProgress (ui/server/src/types.ts) field-for-field:
// the seed-recover counters plus the M4 live seams (crack: candidatesTested;
// passphrase-crack/brain-crack: tested; key-forensics repair: examined).
export interface JobProgressDTO { examined?: number; valid?: number; verified?: number; elapsedMs?: number; candidatesTested?: number; tested?: number }
// Mirrors the server's JobResultSummary (ui/server/src/types.ts) field-for-
// field: the M1 fields plus the crack adapter's meta (throughput, recovery
// flags, detection) and the M3 recovery-suite fields (passphrase recovery
// flag, coin/address echo, brain-crack invalid-key skips, artifacts/forensics
// counts + outputDir + note).
export interface JobResultDTO {
  found: boolean; candidatesTested?: number; elapsedMs?: number;
  throughput?: number; passwordRecovered?: boolean; mnemonicRecovered?: boolean;
  passphraseRecovered?: boolean; walletType?: string; detected?: number;
  addresses?: string[];
  coin?: string; address?: string; invalidKeysSkipped?: number;
  hitCount?: number; scannedFileCount?: number; candidateCount?: number;
  outputDir?: string; note?: string;
}
export interface JobDTO {
  jobId: string; capability: string; status: string;
  createdAt: string; updatedAt: string;
  progress?: JobProgressDTO; result?: JobResultDTO; error?: string; secretAvailable: boolean;
}

import { TOKEN_META_NAME, takeTokenFromUrl, tokenFromDocument, withTokenQuery } from "./token";

// --- M4 T2: token auth client ---
// Session-scoped token store. sessionStorage (not localStorage): the token is
// NOT a recovered secret — it is cleared when the browser tab closes.
const TOKEN_KEY = "ui-token";

let authToken: string | null = null;

/** The stored token, lazily read from sessionStorage on first use. */
export function storedToken(): string | null {
  if (authToken === null && typeof sessionStorage !== "undefined") {
    authToken = sessionStorage.getItem(TOKEN_KEY);
  }
  return authToken;
}

export function setToken(token: string): void {
  authToken = token;
  if (typeof sessionStorage !== "undefined") sessionStorage.setItem(TOKEN_KEY, token);
}

/**
 * Boot-time capture: the operator opens the UI as http://127.0.0.1:<port>/#token=<t> (a fragment is never sent
 * to the server; ?token=<t> also works). The token is stored for the tab and stripped from the address bar
 * (history.replaceState) so it does not linger in history or shared links. Called from main.tsx before render.
 */
export function initTokenFromUrl(): void {
  if (typeof window === "undefined") return;
  const taken = takeTokenFromUrl(window.location.search, window.location.hash);
  if (taken.token === null) return;
  setToken(taken.token);
  window.history.replaceState(null, "", window.location.pathname + taken.search + taken.hash);
}

/**
 * Boot-time capture of a token the server embedded in the page as a <meta> tag. That only happens when the
 * operator opted in with UI_INJECT_TOKEN=1 on a loopback bind; otherwise this finds nothing and the URL
 * fragment (or TokenGate) supplies the token. The tag is removed once read.
 */
export function initTokenFromMeta(): void {
  if (typeof document === "undefined") return;
  const token = tokenFromDocument(document);
  if (token === null) return;
  setToken(token);
  document.querySelector(`meta[name="${TOKEN_META_NAME}"]`)?.remove();
}

/** An EventSource URL carrying the stored token (EventSource cannot set request headers). */
export function withToken(url: string): string {
  return withTokenQuery(url, storedToken());
}

/** Authorization header for fetch calls when a token is stored. */
export function authHeaders(base: Record<string, string> = {}): Record<string, string> {
  const token = storedToken();
  return token !== null ? { ...base, Authorization: `Bearer ${token}` } : base;
}

// 401 gate: App subscribes and renders TokenGate; listeners fire on any 401.
type UnauthorizedListener = () => void;
const unauthorizedListeners = new Set<UnauthorizedListener>();

export function onUnauthorized(fn: UnauthorizedListener): () => void {
  unauthorizedListeners.add(fn);
  return () => { unauthorizedListeners.delete(fn); };
}

export async function api<T>(path: string, init?: RequestInit): Promise<T> {
  const res = await fetch(path, { ...init, headers: { "Content-Type": "application/json", ...authHeaders(init?.headers as Record<string, string> | undefined) } });
  const body = await res.json().catch(() => ({}));
  if (res.status === 401) for (const fn of unauthorizedListeners) fn();
  if (!res.ok) throw new Error((body as { error?: { message?: string } }).error?.message ?? `HTTP ${res.status}`);
  return body as T;
}

export const listJobs = () => api<{ jobs: JobDTO[] }>("/api/jobs");
export const getJob = (id: string) => api<{ job: JobDTO }>(`/api/jobs/${id}`);
export const startJob = (capability: string, params: Record<string, unknown>) =>
  api<{ job: JobDTO }>("/api/jobs", { method: "POST", body: JSON.stringify({ capability, params }) });
export const cancelJob = (id: string) => api<{ cancelled: boolean }>(`/api/jobs/${id}/cancel`, { method: "POST" });
export const revealSecrets = (id: string) =>
  api<{ secrets: { name: string; value: string }[] }>(`/api/jobs/${id}/secrets`);

// --- M2 surface: manifest, health, and the sync pipeline endpoints ---
// Types mirror the server DTOs in ui/server/src (manifest.ts, routes/*,
// adapters/*) exactly; keep them in sync when the server contracts change.

export interface ManifestCommandDTO { id: string; label: string; mode: "sync" | "job"; endpoint: string; group?: string }
export interface HealthDTO { ok: boolean; version: string; sessionDir: string; uptimeMs: number }

export type IntakeCategory =
  | "personal" | "interests_fandoms" | "password_habits"
  | "temporal" | "technical" | "direct_guesses";
export interface IntakeQuestionDTO {
  category: IntakeCategory; type: "input" | "confirm" | "list";
  name: string; message: string; choices?: string[]; default?: unknown; help?: string;
}
export interface IntakeQuestionsDTO { categories: { id: string; title: string }[]; questions: IntakeQuestionDTO[] }
export interface IntakeResultDTO { ok: boolean; output: string; profile: unknown; reportLines: string[]; error?: string }
export interface ProfileEntryDTO { name: string; path: string; modifiedMs: number; sizeBytes: number }

export type WalletTypeDTO =
  | "keplr" | "bitcoin-core" | "electrum" | "metamask" | "bip38" | "aegis"
  | "cosmostation" | "exodus" | "eternl" | "leap" | "unknown";
export interface IdentifyResultDTO {
  ok: boolean; detected: boolean; type: WalletTypeDTO; confidence: number; version: string | null;
  pluginAvailable: boolean; redactedParams: Record<string, unknown>; reportLines: string[]; error?: string;
}

/** DecryptResult minus `mnemonic` (the server splits it into `secrets`). */
export interface DecryptResultDTO {
  ok: boolean; confirmed: boolean; status: "confirmed" | "not_confirmed" | "error"; verified: boolean;
  verificationDetails: string; address: string | null; recovered: boolean; reportLines: string[]; error?: string;
}
// no-store; never persist — this response may carry the recovered mnemonic inline in `secrets`.
export interface DecryptSyncDTO { result: DecryptResultDTO; secrets: { name: "mnemonic"; value: string }[] }

export interface ReportInputDTO {
  sessionDir?: string; format?: "md" | "pdf"; protectionPassword?: string; walletType?: string;
  verifiedAddress?: string; status?: "recovered" | "not_recovered" | "in_progress";
}
export interface ReportResultDTO { ok: boolean; format: string; markdown: string; reportLines: string[]; error?: string }

export interface WipedFileDTO {
  path: string; relativePath: string; size: number; passes: number; bytesOverwritten: number;
  status: "overwritten" | "dry-run" | "error"; error?: string;
}
export interface WipeManifestDTO {
  dir: string; sessionRoot: string; dryRun: boolean; passes: number; files: WipedFileDTO[];
  totalBytes: number; wipedAt: string; error?: string;
}
export interface WipeResultDTO { ok: boolean; dryRun: boolean; manifest: WipeManifestDTO; reportLines: string[]; error?: string }

export const getManifest = () => api<{ commands: ManifestCommandDTO[] }>("/api/commands");
export const getHealth = () => api<HealthDTO>("/api/health");
export const getIntakeQuestions = () => api<IntakeQuestionsDTO>("/api/intake/questions");
export const postIntake = (answers: Record<string, unknown>, name?: string) =>
  api<IntakeResultDTO>("/api/intake", {
    method: "POST",
    body: JSON.stringify({ answers, ...(name !== undefined ? { name } : {}) }),
  });
export const listProfiles = () => api<{ profiles: ProfileEntryDTO[] }>("/api/profiles");
export const postIdentify = (file: string) =>
  api<{ result: IdentifyResultDTO }>("/api/sync/identify", { method: "POST", body: JSON.stringify({ file }) });
// no-store; never persist — `secrets` carries the recovered mnemonic; React state only, never localStorage.
export const postDecrypt = (input: { walletFile: string; password: string; expectedAddress?: string }) =>
  api<DecryptSyncDTO>("/api/sync/decrypt", { method: "POST", body: JSON.stringify(input) });
export const postReport = (input: ReportInputDTO) =>
  api<ReportResultDTO>("/api/sync/report", { method: "POST", body: JSON.stringify(input) });
export const postWipePreview = (sessionDir?: string) =>
  api<{ result: WipeResultDTO }>("/api/sync/wipe-preview", {
    method: "POST",
    body: JSON.stringify({ ...(sessionDir !== undefined ? { sessionDir } : {}) }),
  });

// --- M3 Task 6: path-scan + solana sync surfaces and the fs browse/read pair ---
// Types mirror the server contracts exactly (src/cli/commands/path-scan.ts
// PathScanOutcome, SolanaCommandResult minus privateKey, fs/paths.ts listDir
// entries, routes/fs.ts file-read response); keep them in sync when the
// server contracts change.

/** One derived address: source path, address, encoding format (NOT secret). */
export interface PathScanAddressDTO { path: string; address: string; format: string }
/** One scheme's scan result — the server returns PathScanOutcome verbatim. */
export interface PathScanGroupDTO { coin: string; scheme: string; addresses: PathScanAddressDTO[] }
/**
 * PathScanOutcome (src/cli/commands/path-scan.ts). `reportLines` carries ANSI
 * escapes from the CLI report — the pages deliberately do NOT render them.
 */
export interface PathScanResultDTO { ok: boolean; groups: PathScanGroupDTO[]; reportLines: string[]; error?: string }
// no-store; never persist — `depth` echoes the EFFECTIVE depth (server clamps to 1..20).
export const postPathScan = (input: { mnemonic: string; passphrase?: string; coin?: "btc" | "eth" | "cosmos" | "sol" | "all"; depth?: number }) =>
  api<{ result: PathScanResultDTO; depth: number }>("/api/sync/path-scan", {
    method: "POST",
    body: JSON.stringify(input),
  });

/** SolanaCommandResult minus the additive privateKey field (the server splits it into `secrets`). */
export interface SolanaResultDTO { ok: boolean; address: string | null; privateKeyEmitted: boolean; written: string | null; error?: string }
// no-store; never persist — `secrets` carries the privateKey when a keypair was emitted.
export const postSolana = (input: { keypair: string; out?: string }) =>
  api<{ result: SolanaResultDTO; secrets: { name: "privateKey"; value: string }[] }>("/api/sync/solana", {
    method: "POST",
    body: JSON.stringify(input),
  });

/** One directory entry from GET /api/fs (names/sizes/kind only — no content). */
export interface FsEntryDTO { name: string; path: string; kind: "dir" | "file"; size: number }
export const listFs = (path: string) =>
  api<{ path: string; entries: FsEntryDTO[] }>(`/api/fs?path=${encodeURIComponent(path)}`);

/** GET /api/fs/file — text-only read; oversized files come back truncated (first 1 MB). */
export interface FsFileDTO { path: string; content: string; sizeBytes: number; truncated: boolean }
export const readFsFile = (path: string) => api<FsFileDTO>(`/api/fs/file?path=${encodeURIComponent(path)}`);
