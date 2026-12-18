import { describe, it, expect } from "vitest";
import { mkdtempSync, readFileSync, readdirSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { EventEmitter } from "node:events";
import type { ChildProcess } from "node:child_process";
import { loadWorkflows, interpolate, resolveParams } from "../../src/network-xray/loader.js";
import { runWorkflow } from "../../src/network-xray/runner.js";
import { verifyManifest } from "../../src/network-xray/evidence.js";
import { resolveRpa, rpaCandidate } from "../../src/network-xray/parser.js";
import type { Workflow } from "../../src/network-xray/types.js";
import type { ToolStatus } from "../../src/network-xray/tool-check.js";

const WORKFLOWS_DIR = join(process.cwd(), "src/network-xray/workflows");
const DRYROOT = mkdtempSync(join(tmpdir(), "xray-dry-"));
const EXPECTED_IDS = [
  "wifi-survey", "evil-twin-baseline", "nzyme-monitor",
  "ble-scan", "ble-irk-track",
  "cellular-baseline", "rayhunter-monitor",
  "middlebox-detect", "path-comparison", "ooni-probe",
  "correlate", "full-recon",
];

function sampleParams(wf: Workflow): Record<string, unknown> {
  const out: Record<string, unknown> = {};
  for (const p of wf.params) {
    switch (p.type) {
      case "number": out[p.id] = 5; break;
      case "boolean": out[p.id] = true; break;
      case "enum": out[p.id] = p.enum?.[0] ?? "sample"; break;
      default: out[p.id] = "sample";
    }
  }
  return out;
}

function fakeSpawn(): ChildProcess {
  const emitter = new EventEmitter();
  const child = {
    stdout: new EventEmitter(),
    stderr: new EventEmitter(),
    on: emitter.on.bind(emitter),
    emit: emitter.emit.bind(emitter),
  } as unknown as ChildProcess;
  setImmediate(() => { emitter.emit("close", 0); });
  return child;
}

function allToolsFound(wf: Workflow): ToolStatus[] {
  return wf.tools.map((t) => ({ bin: t.bin, pkg: t.pkg, found: true, version: "0", path: "/usr/bin/x", optional: t.optional, installHint: "", checkOutput: "" }));
}

describe("xray workflow catalog (X2-X6)", () => {
  const workflows = loadWorkflows(WORKFLOWS_DIR);
  it("contains exactly the 12 blueprint workflows", () => {
    expect(workflows.map((w) => w.id).sort()).toEqual([...EXPECTED_IDS].sort());
  });
  it("covers all five categories", () => {
    const categories = new Set(workflows.map((w) => w.category));
    expect([...categories].sort()).toEqual(["ble", "cellular", "correlation", "middlebox", "wifi"]);
  });
  it("every step and output interpolates with a full param set", () => {
    const ctx = { params: {} as Record<string, string | number | boolean | string[]>, outdir: "/ev/run", timestamp: "2026-01-01T00:00:00Z" };
    for (const wf of workflows) {
      const provided = sampleParams(wf);
      const resolved = resolveParams(wf, provided);
      for (const p of wf.params) ctx.params[p.id] = resolved[p.id] ?? "";
      for (const step of wf.steps) expect(() => interpolate(step.cmd, ctx)).not.toThrow();
      for (const out of wf.outputs) expect(() => interpolate(out.path, ctx)).not.toThrow();
    }
  });
  it("contains no attack verbs (passive capture + measurement only)", () => {
    const attack = /(deauth|disassociat|injection|jamming|probe injection|active probe|send (deauth|disassoc|probe))/i;
    for (const file of readdirSync(WORKFLOWS_DIR)) {
      if (!file.endsWith(".workflow.json")) continue;
      const body = readFileSync(join(WORKFLOWS_DIR, file), "utf8");
      expect(body, file).not.toMatch(attack);
    }
  });
  it("dry-runs every workflow with mocked tools and commands", async () => {
    for (const wf of workflows) {
      const result = await runWorkflow(wf, sampleParams(wf), {
        evidenceRoot: DRYROOT,
        spawnImpl: () => fakeSpawn(),
        toolCheckImpl: (w) => allToolsFound(w),
      });
      expect(result.status, wf.id).toBe("completed");
      expect(result.steps.every((s) => s.status === "ok"), wf.id).toBe(true);
      expect(verifyManifest(result.outdir).valid, wf.id).toBe(true);
    }
  });
});

describe("xray RPA resolution (ble-irk-track)", () => {
  const irk = "00112233445566778899aabbccddeeff";
  it("computes the AES-128 candidate and resolves matching addresses", () => {
    const prand = "aabbccddeeff0011";
    const candidate = rpaCandidate(irk, prand);
    expect(candidate).toMatch(/^[0-9A-F]{2}(:[0-9A-F]{2}){5}$/);
    const { resolved, unresolved } = resolveRpa(irk, [
      { address: candidate, prand },
      { address: "FF:FF:FF:FF:FF:FF", prand },
      { address: "AA:BB:CC:DD:EE:FF" },
    ]);
    expect(resolved).toHaveLength(1);
    expect(resolved[0]?.address).toBe(candidate);
    expect(unresolved).toHaveLength(2);
  });
});