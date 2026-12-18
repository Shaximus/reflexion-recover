import { createHash } from "node:crypto";
import { existsSync, mkdirSync, readFileSync, readdirSync, statSync, writeFileSync } from "node:fs";
import { hostname, networkInterfaces, release } from "node:os";
import { join, relative } from "node:path";
import type { SensorInfo } from "./types.js";

export function sensorInfo(): SensorInfo {
  return {
    hostname: hostname(),
    kernel: release(),
    utc: new Date().toISOString(),
    interfaces: Object.keys(networkInterfaces()),
  };
}

export function createRunDir(root: string, runId: string): string {
  const dir = join(root, runId);
  mkdirSync(dir, { recursive: true });
  return dir;
}

export function sha256File(path: string): string {
  return createHash("sha256").update(readFileSync(path)).digest("hex");
}

function walk(dir: string): string[] {
  const out: string[] = [];
  for (const entry of readdirSync(dir, { withFileTypes: true })) {
    const full = join(dir, entry.name);
    if (entry.isDirectory()) out.push(...walk(full));
    else if (entry.isFile()) out.push(full);
  }
  return out;
}

function hashManifest(lines: string[]): string {
  return createHash("sha256").update(lines.join("\n")).digest("hex");
}

export interface EvidenceMeta {
  workflowId: string;
  params: Record<string, unknown>;
  startedAt: string;
  endedAt: string;
  status: string;
  sensor: SensorInfo;
}

/** Write MANIFEST.sha256 + run-metadata.json exactly once. Throws if a manifest already exists. */
export function finalizeEvidence(dir: string, meta: EvidenceMeta): { manifestPath: string; manifestHash: string; metadataPath: string } {
  const manifestPath = join(dir, "MANIFEST.sha256");
  const metadataPath = join(dir, "run-metadata.json");
  if (existsSync(manifestPath)) throw new Error(`manifest already exists — evidence is immutable: ${manifestPath}`);
  const files = walk(dir).filter((f) => f !== manifestPath && f !== metadataPath);
  const lines = files
    .map((f) => `${sha256File(f)}  ${relative(dir, f)}`)
    .sort();
  writeFileSync(manifestPath, `${lines.join("\n")}\n`);
  const manifestHash = hashManifest(lines);
  writeFileSync(metadataPath, `${JSON.stringify({ ...meta, manifestHash }, null, 2)}\n`);
  return { manifestPath, manifestHash, metadataPath };
}

/** Re-hash every manifest line; changed or missing files invalidate the evidence. */
export function verifyManifest(dir: string): { valid: boolean; changed: string[] } {
  const manifestPath = join(dir, "MANIFEST.sha256");
  if (!existsSync(manifestPath)) return { valid: false, changed: ["MANIFEST.sha256 (missing)"] };
  const changed: string[] = [];
  for (const line of readFileSync(manifestPath, "utf8").split("\n").filter((l) => l.length > 0)) {
    const [hash, rel] = line.split("  ");
    if (hash === undefined || rel === undefined) { changed.push(line); continue; }
    const full = join(dir, rel);
    if (!existsSync(full) || !statSync(full).isFile() || sha256File(full) !== hash) changed.push(rel);
  }
  return { valid: changed.length === 0, changed };
}