import { existsSync, readFileSync, readdirSync } from "node:fs";
import { join } from "node:path";
import { WorkflowSchema, type Param, type ParamValue, type Workflow } from "./types.js";

/** Load and Zod-validate every *.workflow.json in dir (sorted for determinism). */
export function loadWorkflows(dir: string): Workflow[] {
  if (!existsSync(dir)) return [];
  const out: Workflow[] = [];
  for (const file of readdirSync(dir).sort()) {
    if (!file.endsWith(".workflow.json")) continue;
    const raw: unknown = JSON.parse(readFileSync(join(dir, file), "utf8"));
    out.push(WorkflowSchema.parse(raw));
  }
  return out;
}

/** {{param}} / {{outdir}} / {{timestamp}} interpolation; unknown params throw. */
export function interpolate(template: string, ctx: { params: Record<string, ParamValue>; outdir: string; timestamp: string }): string {
  return template.replace(/\{\{([a-zA-Z0-9_-]+)\}\}/g, (_m: string, key: string) => {
    if (key === "outdir") return ctx.outdir;
    if (key === "timestamp") return ctx.timestamp;
    const value = ctx.params[key];
    if (value === undefined) throw new Error(`unknown workflow parameter: ${key}`);
    return Array.isArray(value) ? value.join(",") : String(value);
  });
}

/** Validate user-supplied params against the workflow's param schema, applying defaults. */
export function resolveParams(workflow: Workflow, provided: Record<string, unknown>): Record<string, ParamValue> {
  const resolved: Record<string, ParamValue> = {};
  for (const param of workflow.params) {
    const raw = provided[param.id];
    const absent = raw === undefined || raw === null || raw === "";
    if (absent) {
      if (param.required && param.default === undefined) throw new Error(`missing required param: ${param.id}`);
      if (param.default !== undefined) resolved[param.id] = param.default as ParamValue;
      continue;
    }
    switch (param.type) {
      case "number": {
        const n = Number(raw);
        if (!Number.isFinite(n)) throw new Error(`param ${param.id} must be a number, got: ${String(raw)}`);
        resolved[param.id] = n;
        break;
      }
      case "boolean": {
        const s = String(raw).toLowerCase();
        if (s !== "true" && s !== "false") throw new Error(`param ${param.id} must be a boolean, got: ${String(raw)}`);
        resolved[param.id] = s === "true";
        break;
      }
      case "enum": {
        const s = String(raw);
        if (param.enum !== undefined && !param.enum.includes(s)) throw new Error(`param ${param.id} must be one of ${param.enum.join(",")}, got: ${s}`);
        resolved[param.id] = s;
        break;
      }
      default:
        resolved[param.id] = String(raw);
    }
  }
  return resolved;
}

export type { Param };