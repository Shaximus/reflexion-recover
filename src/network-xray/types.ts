import { z } from "zod";

export const ToolDepSchema = z.object({
  bin: z.string().min(1),
  pkg: z.string().min(1),
  check: z.string().min(1),
  optional: z.boolean().default(false),
});
export type ToolDep = z.infer<typeof ToolDepSchema>;

export const ParamSchema = z.object({
  id: z.string().min(1),
  label: z.string().min(1),
  type: z.enum(["string", "number", "boolean", "enum"]),
  required: z.boolean().default(false),
  default: z.union([z.string(), z.number(), z.boolean(), z.array(z.string())]).optional(),
  hint: z.string().optional(),
  enum: z.array(z.string()).optional(),
  /** Regex a string value must match in full (JS syntax). Strings are also rejected for control chars, a leading "-" and length > 512. */
  pattern: z.string().optional(),
});
export type Param = z.infer<typeof ParamSchema>;

export const StepSchema = z.object({
  label: z.string().min(1),
  cmd: z.string().min(1),
  timeout: z.string().optional(),
  stream: z.boolean().default(false),
  skip_on_error: z.boolean().default(false),
  requires_root: z.boolean().default(false),
});
export type Step = z.infer<typeof StepSchema>;

export const OutputSchema = z.object({ type: z.string(), path: z.string() });
export type WorkflowOutput = z.infer<typeof OutputSchema>;

export const WorkflowSchema = z.object({
  id: z.string().min(1),
  name: z.string().min(1),
  description: z.string().min(1),
  category: z.enum(["wifi", "ble", "cellular", "middlebox", "correlation"]),
  tools: z.array(ToolDepSchema).default([]),
  params: z.array(ParamSchema).default([]),
  steps: z.array(StepSchema).min(1),
  outputs: z.array(OutputSchema).default([]),
});
export type Workflow = z.infer<typeof WorkflowSchema>;

export type ParamValue = string | number | boolean | string[];

export interface SensorInfo {
  hostname: string;
  kernel: string;
  utc: string;
  interfaces: string[];
}

export interface RunContext {
  runId: string;
  outdir: string;
  timestamp: string;
  params: Record<string, ParamValue>;
  sensor: SensorInfo;
}

export interface StepResult {
  label: string;
  cmd: string;
  status: "ok" | "failed" | "skipped" | "timeout";
  exitCode: number | null;
  stdout: string;
  stderr: string;
  durationMs: number;
}

export interface RunResult {
  runId: string;
  workflowId: string;
  status: "completed" | "failed" | "aborted";
  steps: StepResult[];
  outdir: string;
  manifestPath: string | null;
  manifestHash: string | null;
  metadataPath: string;
  startedAt: string;
  endedAt: string;
  missingTools: string[];
}

export const XRayEventSchema = z.object({
  utc: z.string(),
  sensor_id: z.string(),
  domain: z.enum(["wifi", "ble", "cellular", "wired"]),
  protocol: z.string(),
  event_type: z.string(),
  claimed_identity: z.string(),
  resolved_identity: z.string().optional(),
  channel: z.string().optional(),
  rssi: z.number().optional(),
  details: z.record(z.unknown()).default({}),
  raw_artifact: z.string(),
  raw_hash: z.string(),
  confidence: z.enum(["high", "medium", "low"]).default("medium"),
  alternative_explanations: z.array(z.string()).default([]),
});
export type XRayEvent = z.infer<typeof XRayEventSchema>;