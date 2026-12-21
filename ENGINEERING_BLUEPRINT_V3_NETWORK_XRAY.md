# Engineering Blueprint v3: Network X-Ray Module

**Target executor:** Lumina (Qwen4 35B) or Hannah  
**Project root:** `/home/shax/Projects/tools/crypto-recovery/`  
**Branch:** create `feature/network-xray` from current HEAD  
**Predecessor:** `ENGINEERING_BLUEPRINT_V2.md` (recovery surface expansion, fully shipped)  
**Research basis:** `/home/shax/Desktop/Network-x-ray.md` (Kimi K3.1 Pro research output, 2026-12-18)  
**Arsenal audit:** `/home/shax/Downloads/ARSENAL_AUDIT_2026-12-18/` (Lumina 6-shard parallel audit, 2026-12-18)  
**Existing archive:** `/home/shax/Documents/Library_of_Alexandria/Shatterer_of_Worlds/` (14 GB) + `/home/shax/Projects/tools/Forensics/` (5 GB curated subset)  
**Archive provenance:** DELL_PAYLOAD_MIRROR — 81 GB clone of adversary's Kali laptop (activity window 2023-11 → 2024-05)

---

## Purpose

Add a **Network X-Ray** section to the reflexion-recover web app that packages network forensic tools as one-click automated workflows — like `/skills` but for the operator. Each workflow is a defined sequence of shell commands with parameters, running through the existing job/progress/SSE system. The UI gives simple instructions and buttons; the server spawns processes and streams output; results land in structured reports.

The existing app architecture is the template: CLI command → server adapter → Hono route → job runner with SSE broadcasting → React page. We're adding a new domain (network forensics) on top of the same plumbing.

---

## Design Principles

1. **Same architecture, new domain.** No new frameworks. The job runner, SSE broadcaster, checkpoint system, and manifest-driven sidebar already work. Network workflows plug into the same system.

2. **Workflows are declarative.** Each workflow is a JSON/YAML definition: a name, description, required tools (with install check), parameters, and an ordered list of steps. Each step is a shell command template with parameter substitution. This is NOT a general-purpose scripting engine — it's a playbook runner.

3. **Tool presence is verified before execution.** Every workflow declares its tool dependencies. The server checks `which <tool>` or equivalent before starting. Missing tools get a clear error with install instructions, not a cryptic shell failure.

4. **Evidence discipline is built in.** Every workflow run creates a timestamped output directory, hashes all artifacts (SHA-256), records sensor metadata, and produces a manifest. This follows the evidence chain requirements from the research.

5. **No network attacks.** Workflows use passive capture and controlled measurement only. No deauth, no handshake forcing, no probe injection against third-party networks. The UI makes this clear and the workflow definitions enforce it.

6. **Offline-first where possible.** Analysis workflows (parsing PCAPs, correlating events, timeline building) run locally. Only measurement workflows (OONI, traceroute, curl checks) touch the network, and only the operator's own paths.

---

## Arsenal & Research Inputs

### Kimi K3.1 Pro Research (Network-x-ray.md)

Comprehensive network forensics tool survey. Key recommended stack:

| Layer | Primary Tools | Deploy Method |
|-------|--------------|---------------|
| Wi-Fi evil twin detection | **Nzyme** (expected-state/anomaly engine) + **Kismet** (passive recorder) + **Wireshark/tshark** (frame-level) | `apt install` fresh — no archive versions |
| Hidden SSID de-cloaking | Kismet/Nzyme passive + directed probe from own lab AP | Passive capture — no active attacks on third-party networks |
| BLE surveillance | **BlueZ/btmon** (host-side HCI) + **Sniffle** (OTA BLE PCAP, needs TI CC1352/CC26x2 hardware) | `apt install bluez`; Sniffle from GitHub; hardware TBD |
| Cellular/5G | **SCAT** (Samsung/Qualcomm baseband diagnostics) + **Rayhunter** (LTE CSS detection, needs Orbic RC400L) + **RANVDS** (2G-5G analysis) + **Ransack** (passive tower survey) | SCAT via pip; Rayhunter needs hardware; RANVDS/Ransack from GitHub |
| DPI/middlebox | **tcpdump/Zeek/Suricata** + **OONI Probe** + **Tracebox** + **Scamper** (ECMP-aware traceroute) | `apt install` |
| Correlation | **Malcolm** (wired PCAP + OpenSearch) + **Timesketch** (cross-domain timeline) + **Plaso** (timeline extraction) | Docker compose |

**Critical caveats from the research:**
- Purely passive DPI is impossible to detect from endpoint captures if the device only copies traffic
- MAC/BSSID is readily spoofable — Nzyme explicitly treats it as such
- No maintained push-button tool converts IQ captures into device attribution
- `12:36:aa` prefix has the locally-administered bit set → OUI vendor lookup is impossible → the prefix itself is evidence of intentional identity control
- RF fingerprinting is a research problem, not a deployment option

### Arsenal Audit Findings (6-shard Lumina sweep)

**Deploy-now from archive (no build required):**

| Tool | Archive Path (SoW root) | Use Case |
|------|------------------------|----------|
| evilginx v3.3.0 prebuilt | `evilginx-v3.3.0-linux-64bit/` | Understanding adversary's phishing rig; demo evil-twin phishing flow |
| EyeWitness | `Pack2/eyewitness/` | Web fingerprinting + screenshots of evil-twin/VAP HTTP surfaces |
| evil-ssdp | `Pack2/evil-ssdp/` | Probe TR-069/CWMP gateway + middlebox UPnP behavior |
| webkiller V2 | `webkiller/` | MTR/DNS/reverse-IP/Cloudflare-origin-bypass (middlebox thread) |
| IP-Tracer | `IP-Tracer-master/` | GeoIP/ASN lookup of middlebox egress IP |
| CloudPeler/CrimeFlare v2.2 | `CloudPeler-master/` | Origin-server discovery behind Cloudflare |
| awesome-hacker-search-engines | `awesome-hacker-search-engines-main/` | Wigle.net + MAC-vendor engines for hidden-VAP fleet |
| netsniff-ng oui.conf (836 KB) | `Pack1/netsniff-ng/` | MAC→vendor lookup (useless for 12:36:aa LAA, useful for other BSSIDs) |
| GeoIP.dat + GeoIPv6.dat | `Pack1/GeoIP/` | Offline geo attribution of middlebox/exit IPs |
| linux-exploit-suggester | `Pack1/` | Host/kernel privesc reference |
| platform-tools 35.0.1 | `platform-tools/` | ADB extraction channel + db reads |

**CVE matches from ExploitDB (snapshot 2026-04-25, 46,412 records):**

| Target | Hits | Key Entries |
|--------|------|-------------|
| Sagemcom (Bell Giga Hub family) | 5 | **47936 Cable Haunt RCE** (F@ST 3890, closest to Giga Hub), 41565 Livebox DoS, 29518 F@ST 3184, 37801 F@ST 3864 admin password |
| TR-069/CWMP | 1 | 33731 FriendlyTech ACS 2.8.9 SQLi |
| Nokia FastMile | 0 | Nearest: 46469 GPON BOF, 51535 hard-coded key |
| Qualcomm modem/baseband | 0 | Only GPU-adjacent (Adreno 39504, KGSL 46941) |
| Samsung baseband | 0 | Nearest: KNOX/TrustZone (40913/40914), OMACP WbXml (44724) |
| Wi-Fi 6E / 802.11be | 0 | Snapshot predates adoption |
| BLE/Bluetooth | 6+ | **49754 BleedingTooth zero-click RCE**, 44554/44555 Blueborne, 44326/44327 BNEP, 51850 BLE replay, 4 papers |
| UPnP | 37 | D-Link SOAP RCE, MiniUPnPd, Realtek miniigd — feeds evil-ssdp probing |

**Adversary profile (from root/ — adversary's Kali home directory):**
- Activity window: 2023-11 → 2024-05 (logs wiped June 17 2024, relocation date)
- One SET campaign targeting LAN host `10.0.0.244:443` (VNC reverse shell + PDF-embedded-EXE, QR-delivered)
- msf4 installed but idle — empty history, one :443 bind collision with SET
- evilginx configured (own CA cert valid 2024-05-20→2034) but phishlets empty, `data.db` 0 bytes — **staged, never executed**
- RSA ADB key pair proving Android devices were paired with the Kali laptop
- `.ssh` empty, zsh_history ~10 lines of maintenance only
- **Assessment: a preparer, not a continuous operator — infrastructure staged in May 2024, little evidence of sustained execution on this machine**

**Gaps that require fresh installs:**
- No RF-layer tooling anywhere in archive (no aircrack-ng/kismet/bettercap/hcxdumptool)
- apktool 2.7.0 is damaged + stale (Android 15+ entry compression) — need 2.11+
- androguard is entry-point stubs only (library absent) — need 4.x
- No hashcat Android rules in Pack3
- No Samsung/Bluetooth APKs — must pull from device to investigate hidden-BT-setting
- No modem/baseband firmware CVE coverage
- Android-PIN-Bruteforce is the only S26 technique surviving the ADB-kills-at-offset problem (HID gadget, no ADB)

**Cross-shard corroboration:**
- evilginx CA cert (Pack2) + `.evilginx` config (root/) + v3.3 binary = one staging episode, May 2024
- Botnet archive (Windows-era IRC-C2) is **inconsistent** with the hidden-VAP fleet — the VAPs are infrastructure-grade AP equipment, not host-layer bots
- Pack1 at both locations is content-identical; Projects copy has working .git
- The 86 GB Kali 2023.4 VDI from DELL_PAYLOAD_MIRROR is a salvageable offline forensics VM

---

## Architecture

### Workflow Definition Format

```
src/network-xray/workflows/
├── wifi-survey.workflow.json
├── evil-twin-baseline.workflow.json
├── ble-scan.workflow.json
├── cellular-baseline.workflow.json
├── middlebox-detect.workflow.json
├── path-comparison.workflow.json
├── full-recon.workflow.json
└── correlate.workflow.json
```

Each `.workflow.json`:

```jsonc
{
  "id": "wifi-survey",
  "name": "Wi-Fi Site Survey",
  "description": "Passive scan of all visible APs using Kismet. Records BSSIDs, SSIDs, channels, signal, security, and standards.",
  "category": "wifi",          // wifi | ble | cellular | middlebox | correlation
  "tools": [
    { "bin": "kismet", "pkg": "kismet", "check": "kismet --version", "optional": false },
    { "bin": "tshark", "pkg": "wireshark", "check": "tshark --version", "optional": false }
  ],
  "params": [
    { "id": "interface", "label": "Monitor-mode interface", "type": "string", "required": true, "hint": "e.g., wlan0mon" },
    { "id": "duration", "label": "Capture duration (seconds)", "type": "number", "default": 300 },
    { "id": "channels", "label": "Channel list (comma-separated, or 'hop')", "type": "string", "default": "hop" }
  ],
  "steps": [
    {
      "label": "Create output directory",
      "cmd": "mkdir -p {{outdir}}/wifi-survey-{{timestamp}}"
    },
    {
      "label": "Start Kismet capture",
      "cmd": "kismet -c {{interface}}:channels=\"{{channels}}\" --override kismetdb_log_prefix={{outdir}}/wifi-survey-{{timestamp}}/capture -t {{duration}} --daemonize false",
      "timeout": "{{duration + 30}}s",
      "stream": true
    },
    {
      "label": "Export AP summary",
      "cmd": "kismet_cap_linux_wifi --list-devices {{outdir}}/wifi-survey-{{timestamp}}/capture.kismet > {{outdir}}/wifi-survey-{{timestamp}}/ap-summary.json"
    },
    {
      "label": "Hash artifacts",
      "cmd": "sha256sum {{outdir}}/wifi-survey-{{timestamp}}/* > {{outdir}}/wifi-survey-{{timestamp}}/MANIFEST.sha256"
    }
  ],
  "outputs": [
    { "type": "kismetdb", "path": "capture.kismet" },
    { "type": "json", "path": "ap-summary.json" },
    { "type": "manifest", "path": "MANIFEST.sha256" }
  ]
}
```

### New Source Structure

```
src/network-xray/
├── types.ts              # Workflow, Step, Param, ToolDep, RunResult types
├── loader.ts             # Load and validate .workflow.json files
├── tool-check.ts         # Verify tool presence, version, permissions
├── runner.ts             # Execute workflow steps sequentially, stream output
├── evidence.ts           # Output dir creation, SHA-256 manifest, sensor metadata
├── parser.ts             # Parse Kismet/PCAP/BlueZ/SCAT output into normalized events
└── workflows/            # .workflow.json definitions (see above)

src/cli/commands/
├── xray.ts               # NEW — `recover xray <workflow> [--param=value...]`

ui/server/src/adapters/
├── xray.ts               # NEW — server adapter for network-xray workflows

ui/server/src/routes/
├── xray.ts               # NEW — Hono routes: GET /xray/workflows, POST /xray/run, GET /xray/status/:id

ui/client/src/pages/
├── XRayPage.tsx           # NEW — main Network X-Ray dashboard
├── XRayWorkflowPage.tsx   # NEW — single workflow detail/run page
```

### Integration Points

**Manifest:** Add `network-xray` as a new command group in `ui/server/src/manifest.ts`. The sidebar gets a new section header "Network X-Ray" with sub-entries per workflow category.

**Job Runner:** Network workflows use the existing `jobs/runner.ts` and `jobs/registry.ts`. Each workflow run creates a job with type `xray:<workflow-id>`. The runner spawns child processes and pipes stdout/stderr through the SSE broadcaster.

**Output:** All workflow outputs go to a configurable evidence directory (default: `~/.reflexion-recover/xray-evidence/<run-id>/`). Each run gets a timestamped directory with the raw artifacts and a `MANIFEST.sha256`.

---

## Deliverables

Build in order. Run `npm test` after each file change. Do not proceed if tests regress.

### X1. Workflow Engine Core

**Files:** `src/network-xray/types.ts`, `loader.ts`, `tool-check.ts`, `runner.ts`, `evidence.ts`

The engine that loads workflow definitions, checks tool availability, executes steps, streams output, and produces evidence manifests.

**types.ts:**
- `Workflow` — id, name, description, category, tools[], params[], steps[], outputs[]
- `ToolDep` — bin, pkg, check command, optional flag
- `Param` — id, label, type (string/number/boolean/enum), default, required, hint
- `Step` — label, cmd (template string), timeout, stream flag, skip-on-error flag
- `RunContext` — resolved params, outdir, timestamp, sensor metadata
- `RunResult` — status, step results[], output paths[], manifest hash

**loader.ts:**
- Load all `.workflow.json` from the workflows directory
- Validate against the type schema (use Zod, already a devDependency)
- Template interpolation: `{{param}}` → resolved value, `{{outdir}}` → evidence dir, `{{timestamp}}` → ISO timestamp

**tool-check.ts:**
- For each `ToolDep`, run the check command
- Return structured result: tool name, found (bool), version, path, install hint
- Support `optional: true` — warn but don't block

**runner.ts:**
- Accept a `Workflow` and resolved `RunContext`
- Execute steps sequentially
- Spawn each step as a child process (`child_process.spawn`)
- Pipe stdout/stderr to a callback (for SSE streaming)
- Respect timeouts
- On step failure: log, mark step failed, continue or abort based on step config
- Return `RunResult` with per-step status

**evidence.ts:**
- Create timestamped output directory
- After all steps: walk the directory, SHA-256 each file, write `MANIFEST.sha256`
- Record sensor metadata: hostname, kernel, UTC time, interface names, adapter info
- Write `run-metadata.json` with workflow id, params, start/end time, sensor info

### X2. Workflow Definitions — Wi-Fi

**Files:** `src/network-xray/workflows/wifi-survey.workflow.json`, `evil-twin-baseline.workflow.json`, `nzyme-monitor.workflow.json`

**wifi-survey** — Passive Kismet scan. Params: interface, duration, channels. Outputs: KismetDB, AP summary JSON, PCAP, manifest.

**evil-twin-baseline** — Capture your own AP's fingerprint for comparison. Params: interface, known-bssid, duration. Steps: Kismet capture → tshark beacon extraction → IE fingerprint generation → signal-strength baseline → output report. This establishes the "expected state" that Nzyme compares against.

**nzyme-monitor** — Start/configure a Nzyme tap for continuous monitoring. Params: interface, expected-bssids (comma-separated), alert-webhook (optional). Steps: verify Nzyme installed → configure tap → start monitoring → stream alerts.

### X3. Workflow Definitions — BLE

**Files:** `src/network-xray/workflows/ble-scan.workflow.json`, `ble-irk-track.workflow.json`

**ble-scan** — BlueZ/btmon passive BLE advertisement capture. Params: adapter (e.g., hci0), duration. Steps: start btmon → capture to PCAP → parse advertisements → extract MACs, service UUIDs, manufacturer data, RSSI → output structured JSON.

**ble-irk-track** — For your own device's IRK: resolve RPAs in a capture. Params: irk (hex), pcap-file. Steps: parse BLE advertisements → attempt RPA resolution against supplied IRK → report matches with timestamps. Requires Sniffle hardware for over-the-air capture; falls back to btmon HCI logs.

### X4. Workflow Definitions — Cellular

**Files:** `src/network-xray/workflows/cellular-baseline.workflow.json`, `rayhunter-monitor.workflow.json`

**cellular-baseline** — SCAT diagnostic capture from connected Samsung/Qualcomm device. Params: device (USB path), duration. Steps: start SCAT → capture GSMTAP → extract serving cell, PLMN, bands, ciphers → output baseline JSON + PCAP.

**rayhunter-monitor** — Start Rayhunter on supported hotspot hardware. Params: device-ip. Steps: verify Rayhunter accessible → start monitoring → stream alerts → export PCAP on stop.

### X5. Workflow Definitions — Middlebox/Path

**Files:** `src/network-xray/workflows/middlebox-detect.workflow.json`, `path-comparison.workflow.json`, `ooni-probe.workflow.json`

**middlebox-detect** — Multi-method middlebox detection battery. Params: interface, destinations (comma-separated URLs). Steps: for each destination: curl trace → TTL measurement → TCP fingerprint (via tcpdump) → DNS resolution check → TLS cert chain capture → record all → compare against known-good baseline.

**path-comparison** — A/B path testing through different uplinks. Params: interface-a, interface-b, destinations. Steps: route through A → measurement battery → route through B → measurement battery → diff results → highlight divergences.

**ooni-probe** — OONI Web Connectivity test. Params: urls (comma-separated). Steps: ooniprobe run → export results → parse anomalies → output report.

### X6. Workflow Definitions — Correlation & Full Recon

**Files:** `src/network-xray/workflows/correlate.workflow.json`, `full-recon.workflow.json`

**correlate** — Normalize and cross-reference multiple capture outputs. Params: evidence-dir (containing outputs from previous runs). Steps: parse KismetDB → parse BLE JSON → parse cellular PCAP → normalize to common event schema (UTC, sensor, domain, identity, signal, event_type) → export combined timeline as JSONL → flag high-value correlations (matching LAA prefixes across Wi-Fi/BLE, signal clustering, timing coincidences).

**full-recon** — Orchestrator that runs wifi-survey + ble-scan + middlebox-detect + correlate in sequence. Params: wifi-interface, ble-adapter, duration, destinations. The "do everything" button.

### X7. CLI Command

**File:** `src/cli/commands/xray.ts`

Register as `recover xray` in `src/cli/index.ts`.

```
recover xray list                          # list available workflows
recover xray check <workflow>              # check tool dependencies
recover xray run <workflow> [--param=val]  # run a workflow
recover xray status <run-id>               # check run status
recover xray report <run-id>               # print run results
```

### X8. Server Adapter + Routes

**Files:** `ui/server/src/adapters/xray.ts`, `ui/server/src/routes/xray.ts`

**Adapter:** Wraps the workflow engine. Lists workflows, checks tools, starts runs (creates jobs via the registry), returns status.

**Routes:**
- `GET /api/xray/workflows` — list all workflows with tool status
- `GET /api/xray/workflows/:id` — single workflow detail + param schema
- `POST /api/xray/run` — start a workflow run (body: workflow id + params) → returns job id
- `GET /api/xray/status/:jobId` — job status (proxies to job registry)
- `GET /api/xray/evidence/:runId` — list evidence files for a run
- `GET /api/xray/evidence/:runId/:file` — serve an evidence file

### X9. Client Pages

**Files:** `ui/client/src/pages/XRayPage.tsx`, `ui/client/src/pages/XRayWorkflowPage.tsx`

**XRayPage (dashboard):**
- Grid of workflow cards, grouped by category (Wi-Fi, BLE, Cellular, Middlebox, Correlation)
- Each card shows: name, description, tool status (green/red dots), "Run" button
- Below the grid: recent runs table with status, timestamp, link to results
- "Full Recon" gets a prominent hero card at the top

**XRayWorkflowPage (single workflow):**
- Workflow name and description
- Tool dependency checklist with install instructions for missing tools
- Parameter form (auto-generated from param definitions)
- "Run" button (disabled if required tools missing)
- Live output stream (SSE, same pattern as CrackPage progress)
- Results section: evidence file list with download links, manifest hash, sensor metadata
- "View Report" button for parsed/structured output

### X10. Manifest + Sidebar Integration

**File:** `ui/server/src/manifest.ts`, `ui/client/src/App.tsx`

Add `network-xray` as a command group. The sidebar gets:

```
─── Network X-Ray ───
  Dashboard
  Wi-Fi Survey
  Evil Twin Baseline
  Nzyme Monitor
  BLE Scan
  Cellular Baseline
  Middlebox Detect
  Path Comparison
  Full Recon
```

Each entry maps to the XRayWorkflowPage with the workflow pre-selected.

---

## Tool Installation Workflows

The tool-check system (X1) also powers an **Install** button on each workflow card. When a tool is missing, the UI shows the install command. For convenience, provide a one-click install that runs:

```bash
# Wi-Fi stack
sudo apt install -y kismet wireshark tshark

# Nzyme (from their install docs)
# → workflow card links to https://docs.nzyme.org/

# BLE stack
sudo apt install -y bluez

# Cellular
pip install scat

# Middlebox detection
sudo apt install -y ooniprobe traceroute mtr tcpdump

# Correlation
# Malcolm and Timesketch are Docker-based — provide compose files
```

The app does NOT auto-install anything with sudo. It shows the command and the operator runs it. The tool-check re-runs on page load to update status.

---

## Evidence Directory Structure

```
~/.reflexion-recover/xray-evidence/
├── 2026-12-18T143022Z_wifi-survey/
│   ├── run-metadata.json
│   ├── capture.kismet
│   ├── capture.pcapng
│   ├── ap-summary.json
│   └── MANIFEST.sha256
├── 2026-12-18T144500Z_ble-scan/
│   ├── run-metadata.json
│   ├── btmon.pcap
│   ├── advertisements.json
│   └── MANIFEST.sha256
└── 2026-12-18T150000Z_full-recon/
    ├── wifi/
    ├── ble/
    ├── middlebox/
    ├── correlation/
    │   ├── timeline.jsonl
    │   └── correlations.json
    ├── run-metadata.json
    └── MANIFEST.sha256
```

---

## Normalized Event Schema

All parsers output events in a common format for correlation:

```ts
interface XRayEvent {
  utc: string;              // ISO 8601
  sensor_id: string;        // e.g., "kismet-wlan0mon", "btmon-hci0"
  domain: "wifi" | "ble" | "cellular" | "wired";
  protocol: string;         // e.g., "802.11", "ble-adv", "lte-rrc", "tcp"
  event_type: string;       // e.g., "beacon", "deauth", "advertisement", "handshake"
  claimed_identity: string; // BSSID/MAC/IMSI as claimed
  resolved_identity?: string;
  channel?: string;
  rssi?: number;
  details: Record<string, unknown>;
  raw_artifact: string;     // filename in evidence dir
  raw_hash: string;         // SHA-256 of the raw artifact
  confidence: "high" | "medium" | "low";
  alternative_explanations?: string[];
}
```

This schema follows the research recommendation. The `alternative_explanations` field is critical — it prevents jumping to conclusions. Every anomaly gets documented with what ELSE could explain it.

---

## Security & Operational Constraints

1. **No attack workflows.** The workflow definitions directory must not contain deauth, handshake capture, probe injection, or any active attack against third-party networks. Code review enforced.

2. **No secrets in workflow output.** If a workflow captures traffic containing credentials (e.g., HTTP auth, cleartext passwords), the parser must redact before structured output. Raw PCAPs are retained but not displayed in the UI.

3. **sudo is explicit.** Some tools require elevated privileges (monitor mode, raw sockets). The workflow runner does NOT auto-sudo. Steps requiring root show a clear prompt in the UI: "This step requires root. Run the following command in a terminal: ..."

4. **Evidence integrity.** The SHA-256 manifest is generated AFTER all steps complete. It is never regenerated or appended. If a file changes after manifest creation, it invalidates the evidence.

5. **No network egress from analysis.** Parsing and correlation workflows must not phone home, upload to cloud services, or make network requests. The only workflows that touch the network are measurement workflows (OONI, curl, traceroute), and they touch only the operator's own paths.

---

## Build Order

```
X1 → X2 → X3 → X4 → X5 → X6 → X7 → X8 → X9 → X10
```

X1 is the foundation (workflow engine). X2–X6 are workflow definitions that plug into X1. X7 is the CLI. X8–X9 are the server and client. X10 is the integration glue.

Each deliverable is independently testable:
- X1: unit tests for loader, tool-check, runner, evidence
- X2–X6: validate workflow JSON against schema, dry-run with mocked commands
- X7: CLI integration tests
- X8: API route tests (same pattern as existing adapter tests)
- X9: manual UI verification
- X10: end-to-end manifest/sidebar check

---

## Future Extensions (not in this sprint)

- **Scheduled monitoring:** Run workflows on a cron (e.g., Wi-Fi survey every hour). Uses the existing job system + a scheduler.
- **Alerting:** Nzyme/Rayhunter alert integration → push notification when anomaly detected.
- **Malcolm/Timesketch integration:** Auto-import correlation JSONL into running Malcolm/Timesketch instances.
- **RF fingerprinting module:** IQ capture and analysis workflows. Requires SDR hardware confirmation.
- **Comparative reports:** Diff two runs of the same workflow to show what changed over time.
- **GenieACS integration:** TR-069 survey workflows for managed CPE (Bell modem, FastMile).

---

## Module: Agent Ops Console (blueprint v3.1)

**Revision:** v3.1 (2026-12-18) — Agent Ops Console module added.
**Spec:** `docs/superpowers/specs/2026-12-18-agent-ops-console-design.md` (commit `edd211a`) · **Plan:** `docs/superpowers/plans/2026-12-18-agent-ops-console.md`

### Purpose

Mission-control for autonomous testing: persistent agent card slots (seeded from the Lumina sub-agent roster: coder / explore / plan / verify + operator), per-agent live feeds, resumable stored-sequence tasks, bridge ingest for external runs, and a working web terminal.

### Principles delta

1. **Live backbone is Dragonfly** (Redis Streams + pub/sub), chosen for multithreaded async I/O under ~29 concurrent agents and many terminals; **SQLite is the durable system of record** (slots/tasks/runs/sessions + archived feed rows).
2. **Auto-drain on publish:** every published batch is archived to SQLite immediately and the live stream trimmed to zero — stronger than the spec's periodic flush; feed history survives total Dragonfly loss for dispatch AND bridge runs. Replay reads the union (archive first, live merged by seq).
3. **Security:** every `/api/*` route (except `/api/health`) and the terminal websocket require the per-boot UI token, loopback included; `run`, `resume` and `report` additionally accept the optional `AGENT_OPS_TOKEN` bridge token. The earlier "allow-local" trust mode and the `dev-token` default were removed: a loopback server is reachable by any web page (DNS rebinding, CSRF, cross-site websocket hijacking), and these routes run caller-supplied shell commands. Host, Origin and JSON-body guards sit in front of the token (the token is handed to the UI through the URL fragment, never embedded in the unauthenticated page unless `UI_INJECT_TOKEN=1` is set), and X-Ray parameters are validated and shell-quoted before they reach a command line.
4. **Degraded mode:** if Dragonfly is unreachable at boot the bus serves archive-only and the UI shows a degraded banner (spec §7).

### File layout

```
src/agent-ops/{types,store,feedbus,roster,dispatcher,bridge,terminal}.ts
ui/server/src/routes/agent-ops.ts (+ .test.ts)   REST + SSE + token auth
ui/server/src/adapters/agent-ops.ts               deps build, Dragonfly probe + RedisLike adapter
ui/client/src/pages/AgentOpsPage.tsx              card grid, feeds, resume, tabs
ui/client/src/components/TerminalPanel.tsx         xterm.js + WebSocket
```

### Deliverables (plan tasks T1–T10)

A1 store · A2 feedbus · A3 roster+dispatcher · A4 bridge · A5 routes/adapters · A6 terminal · A7 UI · A8 manifest+blueprint+verify.

### Test plan

vitest per module (store, feedbus with fake Redis, roster, dispatcher with fake executor, bridge idempotency, routes via Hono request, terminal with fake PTY); ui suite for routes/manifest; manual e2e checklist executed 2026-12-18: server boot with Dragonfly up, seeded roster served, bridge report → feed, restart → feed intact, terminal echo + reconnect replay.

### Deviations recorded

- Engine tests live in `tests/unit/agent-ops-*.test.ts` (repo vitest include is `tests/**`), not colocated as first drafted.
- Dragonfly image pulled from `ghcr.io/dragonflydb/dragonfly:latest` (docker.io org images unreachable from this host); container `dragonfly-agentops` on host port **6380** (6379 is occupied by another project's Dragonfly); persistence via `--dbfilename dump --dir /data` (this Dragonfly build has no `--appendonly` flag).
- node-redis v5 adapter quirks handled in `adapters/agent-ops.ts`: `xRead({key, id})` object form, `xTrim(key, "MAXLEN", n)`, and `pSubscribe` callback delivered as `(message, channel)` — remapped to feedbus's `(channel, message)`.
- Run `params` are persisted so resume re-dispatches with the original parameters (spec erratum folded into implementation).
