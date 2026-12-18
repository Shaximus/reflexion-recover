import { describe, it, expect, beforeEach } from "vitest";
import { mkdtempSync, writeFileSync, readFileSync, mkdirSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { buildProgram } from "../../src/cli/index.js";
import { listWorkflows, checkWorkflow, runFromCli, statusReport, reportRun, resolveIrk, correlate, evidenceRoot } from "../../src/cli/commands/xray.js";
import { rpaCandidate } from "../../src/network-xray/parser.js";

let evidenceTmp: string;
beforeEach(() => {
  evidenceTmp = mkdtempSync(join(tmpdir(), "xray-cli-"));
  process.env.XRAY_EVIDENCE_ROOT = evidenceTmp;
});

describe("recover xray CLI (X7)", () => {
  it("registers the xray command group", () => {
    const program = buildProgram();
    const names = program.commands.map((c) => c.name());
    expect(names).toContain("xray");
  });
  it("lists the 12 workflows", async () => {
    const out = await listWorkflows();
    for (const id of ["wifi-survey", "ble-scan", "ble-irk-track", "full-recon"]) expect(out).toContain(id);
    expect(out.split("\n").length).toBe(13);
  });
  it("check reports missing tools with install hints", async () => {
    const out = await checkWorkflow("wifi-survey");
    expect(out).toContain("kismet");
    expect(out).toMatch(/MISSING|present/);
  });
  it("resolve-irk resolves a matching RPA", async () => {
    const irk = "00112233445566778899aabbccddeeff";
    const prand = "cafebabefacefeed";
    const input = join(evidenceTmp, "advs.json");
    writeFileSync(input, JSON.stringify([
      { address: rpaCandidate(irk, prand), prand },
      { address: "00:00:00:00:00:00", prand },
    ]));
    const parsed = JSON.parse(await resolveIrk(irk, input)) as { resolved: unknown[]; unresolved: unknown[] };
    expect(parsed.resolved).toHaveLength(1);
    expect(parsed.unresolved).toHaveLength(1);
  });
  it("correlate builds a timeline and flags locally-administered BSSIDs", async () => {
    const evidence = join(evidenceTmp, "evidence");
    const runDir = join(evidence, "run-a");
    mkdirSync(runDir, { recursive: true });
    writeFileSync(join(runDir, "ap-summary.json"), JSON.stringify([{ bssid: "02:11:22:33:44:55", ssid: "x" }]));
    const out = join(evidenceTmp, "timeline.jsonl");
    const corr = join(evidenceTmp, "correlations.json");
    await correlate(evidence, out, corr);
    expect(readFileSync(out, "utf8").trim().split("\n")).toHaveLength(1);
    const correlations = JSON.parse(readFileSync(corr, "utf8")) as { type: string }[];
    expect(correlations.some((c) => c.type === "locally-administered-bssid")).toBe(true);
  });
  it("run -> status -> report round-trips through the evidence root", async () => {
    const irk = "00112233445566778899aabbccddeeff";
    const pcap = join(evidenceTmp, "cap.txt");
    writeFileSync(pcap, "not a real pcap");
    const run = await runFromCli("ble-irk-track", { irk, "pcap-file": pcap });
    expect(run.status).toBe("failed"); // `recover` is not on PATH inside the test shell
    const status = await statusReport(run.runId);
    expect(status).toContain(run.runId);
    expect(status).toContain("integrity");
    const report = await reportRun(run.runId);
    expect(report).toContain("Create output directory");
    expect(report).toContain("Resolve RPAs against IRK");
    expect(evidenceRoot()).toBe(evidenceTmp);
  });
});