// The capability manifest — the single source of truth for operator-visible
// surfaces. `/api/commands` (routes/health.ts) serves: manifest entries whose
// mode is "sync", PLUS job entries whose id has a registered runner in
// JobService — the manifest never advertises a job capability that isn't
// registered. Nine entries: the M2 operator surface plus the first two M3
// recovery-suite jobs (passphrase-crack, brain-crack).

export interface CapabilityManifestEntry {
  id: string;
  label: string;
  mode: "sync" | "job";
  endpoint: string;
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
];
