export interface JobProgressDTO { examined?: number; valid?: number; verified?: number; elapsedMs?: number }
export interface JobResultDTO { found: boolean; candidatesTested?: number; elapsedMs?: number; addresses?: string[]; note?: string }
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
