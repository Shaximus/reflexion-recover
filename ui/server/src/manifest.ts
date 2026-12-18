// The capability manifest — the single source of truth for operator-visible
// surfaces. `/api/commands` (routes/health.ts) serves: manifest entries whose
// mode is "sync", PLUS job entries whose id has a registered runner in
// JobService — the manifest never advertises a job capability that isn't
// registered. Sixteen entries: the M2 operator surface plus the seven M3
// recovery-suite capabilities (passphrase-crack, brain-crack, key-forensics,
// artifacts, forensics jobs; solana + path-scan sync) — full command parity.

export interface CapabilityManifestEntry {
  id: string;
  label: string;
  mode: "sync" | "job";
  endpoint: string;
  /** Optional sidebar group header (blueprint v3 X10: "Network X-Ray" section). */
  group?: string;
}

export const CAPABILITY_MANIFEST: CapabilityManifestEntry[] = [
  { id: "seed-recover", label: "Seed Recover", mode: "job", endpoint: "/api/jobs" },
  { id: "intake", label: "Intake", mode: "sync", endpoint: "/api/intake" },
  { id: "identify", label: "Identify", mode: "sync", endpoint: "/api/sync/identify" },
  { id: "decrypt", label: "Decrypt", mode: "sync", endpoint: "/api/sync/decrypt" },
  { id: "crack", label: "Crack", mode: "job", endpoint: "/api/jobs" },
  { id: "report", label: "Generate Report", mode: "sync", endpoint: "/api/sync/report" },
  { id: "wipe", label: "Secure Wipe", mode: "job", endpoint: "/api/jobs" },
  { id: "passphrase-crack", label: "Passphrase Crack", mode: "job", endpoint: "/api/jobs" },
  { id: "brain-crack", label: "Brain Crack", mode: "job", endpoint: "/api/jobs" },
  { id: "key-forensics", label: "Key Forensics", mode: "job", endpoint: "/api/jobs" },
  { id: "solana", label: "Solana Import", mode: "sync", endpoint: "/api/sync/solana" },
  { id: "artifacts", label: "Artifacts Scan", mode: "job", endpoint: "/api/jobs" },
  { id: "forensics", label: "Forensics Carve", mode: "job", endpoint: "/api/jobs" },
  { id: "path-scan", label: "Path Scan", mode: "sync", endpoint: "/api/sync/path-scan" },
  { id: "agent-ops", label: "Agent Ops", mode: "sync", endpoint: "/api/agent-ops/slots" },
  { id: "xray", label: "Network X-Ray", mode: "job", endpoint: "/api/jobs", group: "Network X-Ray" },
  { id: "xray-wifi-survey", label: "Wi-Fi Site Survey", mode: "sync", endpoint: "/api/xray/run", group: "Network X-Ray" },
  { id: "xray-evil-twin-baseline", label: "Evil Twin Baseline", mode: "sync", endpoint: "/api/xray/run", group: "Network X-Ray" },
  { id: "xray-nzyme-monitor", label: "Nzyme Monitor", mode: "sync", endpoint: "/api/xray/run", group: "Network X-Ray" },
  { id: "xray-ble-scan", label: "BLE Advertisement Scan", mode: "sync", endpoint: "/api/xray/run", group: "Network X-Ray" },
  { id: "xray-ble-irk-track", label: "BLE IRK RPA Resolution", mode: "sync", endpoint: "/api/xray/run", group: "Network X-Ray" },
  { id: "xray-cellular-baseline", label: "Cellular Baseline (SCAT)", mode: "sync", endpoint: "/api/xray/run", group: "Network X-Ray" },
  { id: "xray-rayhunter-monitor", label: "Rayhunter LTE Monitor", mode: "sync", endpoint: "/api/xray/run", group: "Network X-Ray" },
  { id: "xray-middlebox-detect", label: "Middlebox Detection Battery", mode: "sync", endpoint: "/api/xray/run", group: "Network X-Ray" },
  { id: "xray-path-comparison", label: "A/B Path Comparison", mode: "sync", endpoint: "/api/xray/run", group: "Network X-Ray" },
  { id: "xray-ooni-probe", label: "OONI Web Connectivity Probe", mode: "sync", endpoint: "/api/xray/run", group: "Network X-Ray" },
  { id: "xray-correlate", label: "Cross-Domain Correlation", mode: "sync", endpoint: "/api/xray/run", group: "Network X-Ray" },
  { id: "xray-full-recon", label: "Full Recon", mode: "sync", endpoint: "/api/xray/run", group: "Network X-Ray" },
];
