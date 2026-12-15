export interface JobProgressDTO { examined?: number; valid?: number; verified?: number; elapsedMs?: number }
// Mirrors the server's JobResultSummary (ui/server/src/types.ts): the M1
// fields plus the crack adapter's meta (throughput, recovery flags, detection)
// and the M3 recovery-suite fields (passphrase recovery flag, coin/address
// echo, brain-crack invalid-key skips).
export interface JobResultDTO {
  found: boolean; candidatesTested?: number; elapsedMs?: number;
  throughput?: number; passwordRecovered?: boolean; mnemonicRecovered?: boolean;
  passphraseRecovered?: boolean; walletType?: string; detected?: number;
  addresses?: string[]; note?: string;
  coin?: string; address?: string; invalidKeysSkipped?: number;
}
export interface JobDTO {
  jobId: string; capability: string; status: string;
  createdAt: string; updatedAt: string;
  progress?: JobProgressDTO; result?: JobResultDTO; error?: string; secretAvailable: boolean;
}

export async function api<T>(path: string, init?: RequestInit): Promise<T> {
  const res = await fetch(path, { ...init, headers: { "Content-Type": "application/json", ...(init?.headers ?? {}) } });
  const body = await res.json().catch(() => ({}));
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

export interface ManifestCommandDTO { id: string; label: string; mode: "sync" | "job"; endpoint: string }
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
