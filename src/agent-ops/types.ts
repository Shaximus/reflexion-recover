export type SlotKind = "roster" | "operator";
export interface Slot { id: string; name: string; role: string; kind: SlotKind; created_at: string; }
export interface TaskStep { label: string; cmd: string; timeout_s?: number; }
export interface TaskDef { steps: TaskStep[]; }
export interface Task { id: string; slot_id: string; name: string; definition: TaskDef; created_at: string; updated_at: string; }
export type RunKind = "dispatch" | "bridge";
export type RunStatus = "running" | "stopped" | "failed" | "completed";
export interface Run { id: string; slot_id: string; task_id: string | null; kind: RunKind; status: RunStatus; started_at: string; ended_at: string | null; resume_of: string | null; label: string | null; params: Record<string, string> | null; }
export type FeedStream = "stdout" | "stderr" | "status";
export interface FeedEvent { run_id: string; seq: number; utc: string; source: string; stream: FeedStream; line: string; meta: Record<string, unknown> | null; }
export interface TerminalSession { id: string; created_at: string; last_active: string; }