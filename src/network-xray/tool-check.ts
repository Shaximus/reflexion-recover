import { spawnSync } from "node:child_process";
import type { ToolDep, Workflow } from "./types.js";

export interface ToolStatus {
  bin: string;
  pkg: string;
  found: boolean;
  version: string | null;
  path: string | null;
  optional: boolean;
  installHint: string;
  checkOutput: string;
}

export function checkTool(dep: ToolDep): ToolStatus {
  const check = spawnSync(dep.check, { shell: true, timeout: 10_000, encoding: "utf8" });
  const found = check.status === 0;
  const output = `${check.stdout ?? ""}${check.stderr ?? ""}`.trim();
  const versionMatch = /(\d+\.\d+[\d.]*)/.exec(output);
  const where = spawnSync(`command -v ${dep.bin}`, { shell: true, encoding: "utf8" });
  return {
    bin: dep.bin,
    pkg: dep.pkg,
    found,
    version: versionMatch?.[1] ?? null,
    path: found && where.status === 0 ? (where.stdout ?? "").trim() : null,
    optional: dep.optional,
    installHint: `install ${dep.pkg} (e.g. sudo apt install ${dep.pkg})`,
    checkOutput: output.slice(0, 300),
  };
}

export function checkTools(workflow: Workflow): ToolStatus[] {
  return workflow.tools.map(checkTool);
}

export function missingRequired(statuses: ToolStatus[]): ToolStatus[] {
  return statuses.filter((s) => !s.found && !s.optional);
}