import { existsSync, readFileSync, readdirSync } from "node:fs";
import { homedir } from "node:os";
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

const SAFE_BARE = /^[A-Za-z0-9_@%+=:,./-]+$/;

/**
 * POSIX shell quoting for one word. Strings made only of characters that are
 * inert in every shell context stay as they are (so commands stay readable);
 * anything else is wrapped in single quotes with embedded quotes escaped.
 * Single quotes are the one quoting form in which the shell interprets nothing.
 */
export function shellQuote(value: string): string {
  if (value === "") return "''";
  if (SAFE_BARE.test(value)) return value;
  return `'${value.replace(/'/g, `'\\''`)}'`;
}

/**
 * {{param}} / {{outdir}} / {{timestamp}} interpolation; unknown params throw.
 * Every substituted value is shell-quoted, so a parameter can only ever be an
 * argument: templates must NOT wrap placeholders in their own quotes.
 */
export function interpolate(template: string, ctx: { params: Record<string, ParamValue>; outdir: string; timestamp: string }): string {
  return template.replace(/\{\{([a-zA-Z0-9_-]+)\}\}/g, (_m: string, key: string) => {
    if (key === "outdir") return shellQuote(ctx.outdir);
    if (key === "timestamp") return shellQuote(ctx.timestamp);
    const value = ctx.params[key];
    if (value === undefined) throw new Error(`unknown workflow parameter: ${key}`);
    return shellQuote(Array.isArray(value) ? value.join(",") : String(value));
  });
}

const MAX_PARAM_LENGTH = 512;

/** A leading "~" or "~/" means the home directory; quoting stops the shell doing it, so do it here. */
function expandHome(s: string): string {
  if (s === "~") return homedir();
  if (s.startsWith("~/")) return join(homedir(), s.slice(2));
  return s;
}

function checkString(id: string, s: string, pattern: string | undefined): string {
  if (s.length > MAX_PARAM_LENGTH) throw new Error(`param ${id} is longer than ${MAX_PARAM_LENGTH} characters`);
  // eslint-disable-next-line no-control-regex
  if (/[\u0000-\u001f\u007f]/.test(s)) throw new Error(`param ${id} contains control characters`);
  if (s.startsWith("-")) throw new Error(`param ${id} must not start with "-"`);
  if (pattern !== undefined && !new RegExp(pattern).test(s)) throw new Error(`param ${id} does not match the required pattern ${pattern}`);
  return s;
}

/** Validate user-supplied params against the workflow's param schema, applying defaults. */
export function resolveParams(workflow: Workflow, provided: Record<string, unknown>): Record<string, ParamValue> {
  const resolved: Record<string, ParamValue> = {};
  for (const param of workflow.params) {
    const raw = provided[param.id];
    const absent = raw === undefined || raw === null || raw === "";
    if (absent) {
      if (param.required && param.default === undefined) throw new Error(`missing required param: ${param.id}`);
      if (param.default !== undefined) resolved[param.id] = typeof param.default === "string" ? expandHome(param.default) : (param.default as ParamValue);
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
        resolved[param.id] = checkString(param.id, expandHome(String(raw)), param.pattern);
    }
  }
  return resolved;
}

export type { Param };