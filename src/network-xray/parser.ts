import { XRayEventSchema, type XRayEvent } from "./types.js";

const CRED_PATTERN = /(password|passwd|pwd|token|api[_-]?key|secret)=([^\s&;"']+)/gi;
const BASIC_PATTERN = /(Basic)\s+[A-Za-z0-9+/=]+/gi;

/** Mask credentials before anything reaches structured output or the UI. */
export function redact(text: string): string {
  return text.replace(CRED_PATTERN, "$1=[REDACTED]").replace(BASIC_PATTERN, "$1 [REDACTED]");
}

export interface EventInput {
  utc: string;
  sensor_id: string;
  domain: XRayEvent["domain"];
  protocol: string;
  event_type: string;
  claimed_identity: string;
  resolved_identity?: string;
  channel?: string;
  rssi?: number;
  details?: Record<string, unknown>;
  raw_artifact: string;
  raw_hash: string;
  confidence?: XRayEvent["confidence"];
  alternative_explanations?: string[];
}

/** Build a schema-validated XRayEvent with sensible defaults. */
export function makeEvent(input: EventInput): XRayEvent {
  return XRayEventSchema.parse({
    utc: input.utc,
    sensor_id: input.sensor_id,
    domain: input.domain,
    protocol: input.protocol,
    event_type: input.event_type,
    claimed_identity: input.claimed_identity,
    resolved_identity: input.resolved_identity,
    channel: input.channel,
    rssi: input.rssi,
    details: input.details ?? {},
    raw_artifact: input.raw_artifact,
    raw_hash: input.raw_hash,
    confidence: input.confidence ?? "medium",
    alternative_explanations: input.alternative_explanations ?? [],
  });
}

export interface KismetApEntry {
  bssid?: string;
  ssid?: string;
  channel?: number;
  signal?: number | string;
  security?: unknown;
  standards?: unknown;
}

/** Map Kismet AP-summary JSON entries to normalized wifi beacon events. */
export function parseKismetApSummary(entries: unknown[], rawArtifact: string, rawHash: string, sensorId: string): XRayEvent[] {
  const out: XRayEvent[] = [];
  for (const entry of entries) {
    if (entry === null || typeof entry !== "object") continue;
    const o = entry as Record<string, unknown>;
    const bssid = typeof o["bssid"] === "string" ? o["bssid"] : "";
    if (bssid.length === 0) continue;
    const ssid = typeof o["ssid"] === "string" ? o["ssid"] : "";
    const channel = o["channel"] === undefined ? undefined : String(o["channel"]);
    const rssi = typeof o["signal"] === "number" ? o["signal"] : undefined;
    out.push(makeEvent({
      utc: new Date().toISOString(),
      sensor_id: sensorId,
      domain: "wifi",
      protocol: "802.11",
      event_type: "beacon",
      claimed_identity: bssid,
      resolved_identity: ssid.length > 0 ? ssid : undefined,
      channel,
      rssi,
      details: { ssid, security: o["security"] ?? null, standards: o["standards"] ?? null },
      raw_artifact: rawArtifact,
      raw_hash: rawHash,
      confidence: "high",
      alternative_explanations: [
        "BSSID/SSID can be spoofed by a nearby evil twin; beacon presence alone does not prove physical proximity",
        "channel and RSSI vary with reflectors and antenna pattern, not only distance",
      ],
    }));
  }
  return out;
}