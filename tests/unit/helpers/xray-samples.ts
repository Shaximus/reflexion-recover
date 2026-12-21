import type { Param } from "../../../src/network-xray/types.js";

/** Format-correct sample values for string params whose patterns are stricter than a bare word. */
export const REALISTIC: Record<string, string> = {
  irk: "0123456789abcdef0123456789ABCDEF",
  "known-bssid": "AA:BB:CC:DD:EE:FF",
  "expected-bssids": "AA:BB:CC:DD:EE:FF,11:22:33:44:55:66",
  destinations: "example.com,example.org:443",
  urls: "https://example.com/a?b=c,https://example.org/",
  "alert-webhook": "https://hooks.example.com/x",
  "device-ip": "192.168.1.1",
  "pcap-file": "/tmp/capture file.pcapng",
};

/** A value that satisfies the param's type and pattern. */
export function sampleFor(p: Param): string | number | boolean {
  switch (p.type) {
    case "number": return 5;
    case "boolean": return true;
    case "enum": return p.enum?.[0] ?? "sample";
    default: return REALISTIC[p.id] ?? "sample";
  }
}
