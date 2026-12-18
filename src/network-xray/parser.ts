import { createCipheriv } from "node:crypto";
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

/** RPA candidate: first 6 bytes of AES-128-ECB(irk, prand || 0x00*8), colon-formatted.
 *  Convention documented here: prand is zero-padded to the AES block size. */
export function rpaCandidate(irkHex: string, prandHex: string): string {
  const cipher = createCipheriv("aes-128-ecb", Buffer.from(irkHex, "hex"), null);
  cipher.setAutoPadding(false);
  const block = Buffer.concat([Buffer.from(prandHex, "hex"), Buffer.alloc(8)]);
  const raw = cipher.update(block).subarray(0, 6);
  const pairs: string[] = [];
  for (let i = 0; i < raw.length; i += 2) pairs.push(raw.subarray(i, i + 2).toString("hex").padStart(2, "0"));
  return pairs.join(":").toUpperCase();
}

export interface AdvEntry {
  address: string;
  prand?: string;
  rssi?: number;
}

export interface RpaMatch {
  address: string;
  irk: string;
  resolved_at_utc: string;
}

/** Resolve resolvable private addresses in advs against an IRK; entries without prand stay unresolved. */
export function resolveRpa(irkHex: string, advs: AdvEntry[]): { resolved: RpaMatch[]; unresolved: AdvEntry[] } {
  const resolved: RpaMatch[] = [];
  const unresolved: AdvEntry[] = [];
  const normalize = (a: string): string => a.replace(/:/g, "").toLowerCase();
  for (const adv of advs) {
    if (adv.prand === undefined) {
      unresolved.push(adv);
      continue;
    }
    const candidate = rpaCandidate(irkHex, adv.prand);
    if (normalize(candidate) === normalize(adv.address)) {
      resolved.push({ address: adv.address, irk: irkHex, resolved_at_utc: new Date().toISOString() });
    } else {
      unresolved.push(adv);
    }
  }
  return { resolved, unresolved };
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