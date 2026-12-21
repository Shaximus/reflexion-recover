import { describe, it, expect } from "vitest";
import { spawnSync } from "node:child_process";
import { existsSync, mkdtempSync } from "node:fs";
import { homedir, tmpdir } from "node:os";
import { join } from "node:path";
import { interpolate, loadWorkflows, resolveParams, shellQuote } from "../../src/network-xray/loader.js";
import type { Workflow } from "../../src/network-xray/types.js";
import { sampleFor } from "./helpers/xray-samples.js";

const WORKFLOWS_DIR = join(process.cwd(), "src/network-xray/workflows");
const workflows = loadWorkflows(WORKFLOWS_DIR);

/** Values that break out of a naive shell template. Each must reach the program as inert data. */
const NASTY = [
  "x'; touch PWNED #",
  'x"; touch PWNED #',
  "$(touch PWNED)",
  "`touch PWNED`",
  "x\ntouch PWNED",
  "x && touch PWNED",
  "x | touch PWNED",
  "x > PWNED",
  "a b  c",
  "'",
  "\\",
  "*",
  "",
];

function runSh(cmd: string, cwd: string): { stdout: string; status: number | null } {
  const r = spawnSync("sh", ["-c", cmd], { cwd, encoding: "utf8" });
  return { stdout: r.stdout, status: r.status };
}

function wf(params: Workflow["params"]): Workflow {
  return {
    id: "t", name: "t", description: "t", category: "wifi", tools: [], outputs: [],
    steps: [{ label: "s", cmd: "true", timeout: undefined, stream: false, skip_on_error: false, requires_root: false }],
    params,
  };
}

describe("shellQuote", () => {
  it("leaves strings made only of safe characters untouched", () => {
    for (const s of ["wlan0", "1,6,11", "/ev/run-1/x.json", "a.b:c@d%e+f=g", "2026-12-18T00-00-00Z"]) {
      expect(shellQuote(s)).toBe(s);
    }
  });

  it("wraps everything else in single quotes and quotes the empty string", () => {
    expect(shellQuote("a b")).toBe("'a b'");
    expect(shellQuote("")).toBe("''");
    expect(shellQuote("it's")).toBe(`'it'\\''s'`);
  });

  it.each(NASTY)("a real shell receives %j exactly as data and runs nothing", (value) => {
    const cwd = mkdtempSync(join(tmpdir(), "xray-inj-"));
    const r = runSh(`printf '%s' ${shellQuote(value)}`, cwd);
    expect(r.stdout).toBe(value);
    expect(existsSync(join(cwd, "PWNED"))).toBe(false);
  });
});

describe("interpolate", () => {
  it.each(NASTY)("quotes substituted parameter value %j so the command cannot be hijacked", (value) => {
    const cwd = mkdtempSync(join(tmpdir(), "xray-inj-"));
    const cmd = interpolate("printf '%s|%s' {{target}} {{outdir}}", { params: { target: value }, outdir: "/ev/run 1", timestamp: "t" });
    const r = runSh(cmd, cwd);
    expect(r.stdout).toBe(`${value}|/ev/run 1`);
    expect(existsSync(join(cwd, "PWNED"))).toBe(false);
  });

  it("keeps ordinary values readable (no needless quoting)", () => {
    const ctx = { params: { interface: "wlan0mon", channels: ["1", "6"] }, outdir: "/ev/run1", timestamp: "2026-12-18T00:00:00Z" };
    expect(interpolate("scan -c {{interface}} ch={{channels}} d={{outdir}}", ctx)).toBe("scan -c wlan0mon ch=1,6 d=/ev/run1");
  });
});

describe("resolveParams hardening", () => {
  it.each([
    ["newline", "wlan0\ntouch x"],
    ["NUL", "wlan0\u0000"],
    ["escape", "wlan0\u001b[31m"],
    ["leading dash (option injection)", "-oProxyCommand=id"],
    ["over 512 chars", "a".repeat(513)],
  ])("rejects a string param containing %s", (_why, bad) => {
    const w = wf([{ id: "iface", label: "i", type: "string", required: true }]);
    expect(() => resolveParams(w, { iface: bad })).toThrow();
  });

  it("enforces an explicit pattern when the workflow declares one", () => {
    const w = wf([{ id: "bssid", label: "b", type: "string", required: true, pattern: "^[0-9A-Fa-f]{2}(:[0-9A-Fa-f]{2}){5}$" }]);
    expect(resolveParams(w, { bssid: "AA:bb:CC:dd:EE:ff" })).toEqual({ bssid: "AA:bb:CC:dd:EE:ff" });
    expect(() => resolveParams(w, { bssid: "AA:bb:CC:dd:EE:ff; id" })).toThrow(/pattern/);
  });

  it("expands a leading ~/ so quoted paths still point at the home directory", () => {
    const w = wf([{ id: "dir", label: "d", type: "string", required: false, default: "~/.reflexion-recover/xray-evidence" }]);
    expect(resolveParams(w, {})).toEqual({ dir: join(homedir(), ".reflexion-recover/xray-evidence") });
    expect(resolveParams(w, { dir: "~/x" })).toEqual({ dir: join(homedir(), "x") });
  });
});

describe("shipped workflows", () => {
  const USER_PLACEHOLDER_QUOTED = /(["'])\{\{(?!outdir\}\}|timestamp\}\})[A-Za-z0-9_-]+\}\}\1/;

  it("never hand-quote a user placeholder (the engine quotes values itself)", () => {
    for (const w of workflows) for (const s of w.steps) expect(s.cmd, `${w.id}: ${s.label}`).not.toMatch(USER_PLACEHOLDER_QUOTED);
  });

  it("never place a user placeholder inside a double-quoted region (quoting must work wherever it lands)", () => {
    for (const w of workflows) for (const s of w.steps) {
      for (const region of s.cmd.match(/"[^"]*"/g) ?? []) {
        expect(region, `${w.id}: ${s.label}`).not.toMatch(/\{\{(?!outdir\}\}|timestamp\}\})[A-Za-z0-9_-]+\}\}/);
      }
    }
  });

  it("give every string parameter an explicit validation pattern", () => {
    for (const w of workflows) for (const p of w.params) {
      if (p.type === "string") expect(p.pattern, `${w.id}.${p.id}`).toBeTypeOf("string");
    }
  });

  it("produce shell-syntax-valid commands once interpolated with realistic values", () => {
    for (const w of workflows) {
      const provided: Record<string, unknown> = {};
      for (const p of w.params) provided[p.id] = sampleFor(p);
      const params = resolveParams(w, provided);
      for (const s of w.steps) {
        const cmd = interpolate(s.cmd, { params, outdir: "/ev/run 1", timestamp: "2026-01-01T00-00-00Z" });
        const r = spawnSync("bash", ["-n", "-c", cmd], { encoding: "utf8" });
        expect(r.status, `${w.id}: ${s.label}\n${cmd}\n${r.stderr}`).toBe(0);
      }
    }
  });

  it("reject shell metacharacters in identifier-style parameters", () => {
    const survey = workflows.find((w) => w.id === "wifi-survey");
    expect(survey).toBeDefined();
    if (survey === undefined) return;
    expect(() => resolveParams(survey, { interface: "wlan0mon; touch x" })).toThrow();
    expect(() => resolveParams(survey, { interface: "wlan0mon", channels: "1,6,11" })).not.toThrow();
    const twin = workflows.find((w) => w.id === "evil-twin-baseline");
    if (twin === undefined) throw new Error("evil-twin-baseline missing");
    expect(() => resolveParams(twin, { interface: "wlan0mon", "known-bssid": "not-a-mac" })).toThrow();
    expect(() => resolveParams(twin, { interface: "wlan0mon", "known-bssid": "AA:BB:CC:DD:EE:FF" })).not.toThrow();
  });

});
