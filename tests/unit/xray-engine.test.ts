import { describe, it, expect } from "vitest";
import { mkdtempSync, writeFileSync, readFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { loadWorkflows, interpolate, resolveParams } from "../../src/network-xray/loader.js";
import { checkTool, checkTools, missingRequired } from "../../src/network-xray/tool-check.js";
import { createRunDir, finalizeEvidence, verifyManifest, sha256File } from "../../src/network-xray/evidence.js";
import { runWorkflow } from "../../src/network-xray/runner.js";
import { redact, parseKismetApSummary, makeEvent } from "../../src/network-xray/parser.js";
import type { Workflow } from "../../src/network-xray/types.js";

const baseWorkflow = (overrides: Partial<Workflow> = {}): Workflow => ({
  id: "test-wf",
  name: "Test Workflow",
  description: "for tests",
  category: "wifi",
  tools: [],
  params: [],
  steps: [{ label: "noop", cmd: "true", timeout: undefined, stream: false, skip_on_error: false, requires_root: false }],
  outputs: [],
  ...overrides,
});

describe("xray loader", () => {
  it("loads and validates workflow json files, sorted", () => {
    const dir = mkdtempSync(join(tmpdir(), "xray-wf-"));
    const wf = baseWorkflow();
    writeFileSync(join(dir, "b.workflow.json"), JSON.stringify(wf));
    writeFileSync(join(dir, "a.workflow.json"), JSON.stringify({ ...wf, id: "a-wf" }));
    writeFileSync(join(dir, "ignored.txt"), "not a workflow");
    const loaded = loadWorkflows(dir);
    expect(loaded.map((w) => w.id)).toEqual(["a-wf", "test-wf"]);
  });
  it("rejects invalid workflow json", () => {
    const dir = mkdtempSync(join(tmpdir(), "xray-bad-"));
    writeFileSync(join(dir, "bad.workflow.json"), JSON.stringify({ id: "x" }));
    expect(() => loadWorkflows(dir)).toThrow();
  });
  it("interpolates params, outdir and timestamp; throws on unknown param", () => {
    const ctx = { params: { interface: "wlan0mon", channels: ["1", "6"] }, outdir: "/ev/run1", timestamp: "2026-12-18T00:00:00Z" };
    expect(interpolate("scan -c {{interface}} ch={{channels}} d={{outdir}} t={{timestamp}}", ctx))
      .toBe("scan -c wlan0mon ch=1,6 d=/ev/run1 t=2026-12-18T00:00:00Z");
    expect(() => interpolate("{{missing}}", ctx)).toThrow(/unknown workflow parameter/);
  });
  it("resolveParams applies defaults, enforces required, coerces types", () => {
    const wf = baseWorkflow({
      params: [
        { id: "interface", label: "iface", type: "string", required: true, hint: undefined, enum: undefined, default: undefined },
        { id: "duration", label: "dur", type: "number", required: false, hint: undefined, enum: undefined, default: 300 },
        { id: "verbose", label: "verb", type: "boolean", required: false, hint: undefined, enum: undefined, default: undefined },
        { id: "mode", label: "mode", type: "enum", required: false, hint: undefined, enum: ["a", "b"], default: undefined },
      ],
    });
    expect(() => resolveParams(wf, {})).toThrow(/missing required param: interface/);
    expect(resolveParams(wf, { interface: "w0" })).toEqual({ interface: "w0", duration: 300 });
    expect(resolveParams(wf, { interface: "w0", duration: "42", verbose: "true", mode: "a" }))
      .toEqual({ interface: "w0", duration: 42, verbose: true, mode: "a" });
    expect(() => resolveParams(wf, { interface: "w0", mode: "c" })).toThrow(/one of a,b/);
    expect(() => resolveParams(wf, { interface: "w0", duration: "abc" })).toThrow(/must be a number/);
  });
});

describe("xray tool-check", () => {
  it("finds an installed tool and reports a missing one", () => {
    const present = checkTool({ bin: "sha256sum", pkg: "coreutils", check: "sha256sum --version", optional: false });
    expect(present.found).toBe(true);
    expect(present.version).not.toBeNull();
    const absent = checkTool({ bin: "definitely-not-installed", pkg: "nope", check: "definitely-not-installed --version", optional: false });
    expect(absent.found).toBe(false);
    expect(absent.installHint).toContain("nope");
  });
  it("missingRequired ignores optional tools", () => {
    const statuses = checkTools(baseWorkflow({ tools: [
      { bin: "sha256sum", pkg: "coreutils", check: "sha256sum --version", optional: false },
      { bin: "definitely-not-installed", pkg: "nope", check: "nope --version", optional: true },
    ] }));
    expect(missingRequired(statuses)).toHaveLength(0);
  });
});

describe("xray evidence", () => {
  it("writes manifest once and detects tampering", () => {
    const root = mkdtempSync(join(tmpdir(), "xray-ev-"));
    const dir = createRunDir(root, "run1");
    writeFileSync(join(dir, "artifact.txt"), "hello");
    const meta = { workflowId: "w", params: {}, startedAt: "a", endedAt: "b", status: "completed", sensor: { hostname: "h", kernel: "k", utc: "u", interfaces: [] } };
    const first = finalizeEvidence(dir, meta);
    const manifestLines = readFileSync(first.manifestPath, "utf8").trim().split("\n");
    expect(manifestLines).toEqual([`${sha256File(join(dir, "artifact.txt"))}  artifact.txt`]);
    expect(() => finalizeEvidence(dir, meta)).toThrow(/immutable/);
    expect(verifyManifest(dir).valid).toBe(true);
    writeFileSync(join(dir, "artifact.txt"), "tampered");
    const after = verifyManifest(dir);
    expect(after.valid).toBe(false);
    expect(after.changed).toContain("artifact.txt");
    const metadata = JSON.parse(readFileSync(first.metadataPath, "utf8")) as { manifestHash: string };
    expect(metadata.manifestHash).toBe(first.manifestHash);
  });
});

describe("xray runner (dry-run, mocked commands)", () => {
  it("runs steps, streams output, and produces immutable evidence", async () => {
    const root = mkdtempSync(join(tmpdir(), "xray-run-"));
    const wf = baseWorkflow({
      steps: [
        { label: "write", cmd: "echo hello | tee {{outdir}}/hello.txt", timeout: undefined, stream: true, skip_on_error: false, requires_root: false },
        { label: "fail-ok-skip", cmd: "exit 3", timeout: undefined, stream: false, skip_on_error: true, requires_root: false },
        { label: "hash", cmd: "sha256sum {{outdir}}/hello.txt > {{outdir}}/SUMS", timeout: undefined, stream: false, skip_on_error: false, requires_root: false },
      ],
    });
    const chunks: string[] = [];
    const result = await runWorkflow(wf, {}, { evidenceRoot: root, onOutput: (_l, _s, c) => chunks.push(c) });
    expect(result.status).toBe("completed");
    expect(result.steps.map((s) => s.status)).toEqual(["ok", "failed", "ok"]);
    expect(chunks.join("")).toContain("hello");
    expect(verifyManifest(result.outdir).valid).toBe(true);
    expect(readFileSync(join(result.outdir, "hello.txt"), "utf8")).toContain("hello");
  });
  it("aborts on missing required tools without running steps", async () => {
    const root = mkdtempSync(join(tmpdir(), "xray-run-"));
    const wf = baseWorkflow({ tools: [{ bin: "definitely-not-installed", pkg: "nope", check: "nope --version", optional: false }] });
    const result = await runWorkflow(wf, {}, { evidenceRoot: root });
    expect(result.status).toBe("aborted");
    expect(result.missingTools).toEqual(["definitely-not-installed"]);
    expect(result.steps).toHaveLength(0);
  });
  it("fails fast when a non-skippable step fails", async () => {
    const root = mkdtempSync(join(tmpdir(), "xray-run-"));
    const wf = baseWorkflow({
      steps: [
        { label: "fail", cmd: "exit 1", timeout: undefined, stream: false, skip_on_error: false, requires_root: false },
        { label: "never", cmd: "echo never", timeout: undefined, stream: false, skip_on_error: false, requires_root: false },
      ],
    });
    const result = await runWorkflow(wf, {}, { evidenceRoot: root });
    expect(result.status).toBe("failed");
    expect(result.steps.map((s) => s.label)).toEqual(["fail"]);
  });
});

describe("xray parser", () => {
  it("redacts credentials", () => {
    expect(redact("GET /x?token=abc123&password=hunter2")).toBe("GET /x?token=[REDACTED]&password=[REDACTED]");
    expect(redact("Authorization: Basic YWxpY2U6c2VjcmV0")).toBe("Authorization: Basic [REDACTED]");
  });
  it("maps kismet AP entries to normalized events and skips junk", () => {
    const events = parseKismetApSummary(
      [{ bssid: "aa:bb:cc:dd:ee:ff", ssid: "home", channel: 6, signal: -40 }, { bssid: "", ssid: "x" }, null, "junk"],
      "ap-summary.json", "deadbeef", "kismet-wlan0mon",
    );
    expect(events).toHaveLength(1);
    const [ev] = events;
    if (ev === undefined) throw new Error("no event");
    expect(ev.domain).toBe("wifi");
    expect(ev.event_type).toBe("beacon");
    expect(ev.claimed_identity).toBe("aa:bb:cc:dd:ee:ff");
    expect(ev.resolved_identity).toBe("home");
    expect(ev.rssi).toBe(-40);
    expect(ev.alternative_explanations.length).toBeGreaterThan(0);
  });
  it("makeEvent fills defaults", () => {
    const ev = makeEvent({ utc: "u", sensor_id: "s", domain: "ble", protocol: "ble-adv", event_type: "advertisement", claimed_identity: "aa", raw_artifact: "a", raw_hash: "h" });
    expect(ev.confidence).toBe("medium");
    expect(ev.alternative_explanations).toEqual([]);
  });
});