// Pure helpers for handing the per-boot token to the server. No DOM or fetch here so they can be unit tested.

/** Name of the <meta> tag the server injects into the SPA shell (loopback binds only). */
export const TOKEN_META_NAME = "reflexion-ui-token";

/** Must match ui/server/src/terminal-ws.ts. */
const WS_PROTOCOL = "reflexion.v1";
const WS_TOKEN_PREFIX = "reflexion.token.";

interface MetaLookup {
  querySelector(selector: string): { getAttribute(name: string): string | null } | null;
}

/** The token the server injected into the page, or null (wide binds, dev server, old builds). */
export function tokenFromDocument(doc: MetaLookup): string | null {
  const content = doc.querySelector(`meta[name="${TOKEN_META_NAME}"]`)?.getAttribute("content") ?? null;
  return content !== null && content !== "" ? content : null;
}

/** EventSource cannot set headers, so its token rides the ?token= query the server also accepts. */
export function withTokenQuery(url: string, token: string | null): string {
  if (token === null) return url;
  return `${url}${url.includes("?") ? "&" : "?"}token=${encodeURIComponent(token)}`;
}

function base64url(text: string): string {
  const bytes = new TextEncoder().encode(text);
  let bin = "";
  for (const b of bytes) bin += String.fromCharCode(b);
  return btoa(bin).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

/**
 * Subprotocols for `new WebSocket(url, protocols)`. The token goes in the handshake header, not the
 * URL, base64url-encoded because a subprotocol must be an RFC 7230 token (no spaces, commas, quotes).
 */
export function wsProtocols(token: string | null): string[] {
  return token === null ? [WS_PROTOCOL] : [WS_PROTOCOL, `${WS_TOKEN_PREFIX}${base64url(token)}`];
}
