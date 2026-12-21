import { describe, expect, it } from "vitest";
import { TOKEN_META_NAME, takeTokenFromUrl, tokenFromDocument, withTokenQuery, wsProtocols } from "../../ui/client/src/api/token.js";
import { WS_PROTOCOL, WS_TOKEN_PREFIX, checkUpgrade, decodeWsToken } from "../../ui/server/src/terminal-ws.js";

function fakeDoc(content: string | null) {
  return {
    querySelector: (sel: string) =>
      sel === `meta[name="${TOKEN_META_NAME}"]` && content !== null ? { getAttribute: (n: string) => (n === "content" ? content : null) } : null,
  };
}

describe("tokenFromDocument", () => {
  it("reads the token the server injected into the page", () => {
    expect(tokenFromDocument(fakeDoc("abc123"))).toBe("abc123");
  });
  it("returns null when there is no meta tag or it is empty", () => {
    expect(tokenFromDocument(fakeDoc(null))).toBeNull();
    expect(tokenFromDocument(fakeDoc(""))).toBeNull();
  });
});

describe("takeTokenFromUrl (the operator opens the UI with the token in the URL)", () => {
  it("reads it from the fragment, which the browser never sends to the server, and strips it", () => {
    expect(takeTokenFromUrl("", "#token=abc123")).toEqual({ token: "abc123", search: "", hash: "" });
  });
  it("still reads the older ?token= form and strips only that parameter", () => {
    expect(takeTokenFromUrl("?token=abc123&tab=2", "")).toEqual({ token: "abc123", search: "?tab=2", hash: "" });
  });
  it("keeps unrelated fragment parameters and percent-decodes the token", () => {
    expect(takeTokenFromUrl("", "#panel=jobs&token=a%20b%26c")).toEqual({ token: "a b&c", search: "", hash: "#panel=jobs" });
  });
  it("prefers the fragment when both are present and strips both", () => {
    expect(takeTokenFromUrl("?token=old", "#token=new")).toEqual({ token: "new", search: "", hash: "" });
  });
  it("leaves a URL with no token untouched", () => {
    expect(takeTokenFromUrl("?a=1", "#x")).toEqual({ token: null, search: "?a=1", hash: "#x" });
    expect(takeTokenFromUrl("?token=", "#token=")).toEqual({ token: null, search: "?token=", hash: "#token=" });
  });
});

describe("withTokenQuery (EventSource cannot set headers)", () => {
  it("appends the token as ?token=", () => {
    expect(withTokenQuery("/api/jobs/1/events", "abc")).toBe("/api/jobs/1/events?token=abc");
  });
  it("extends an existing query string", () => {
    expect(withTokenQuery("/api/x?after=3", "abc")).toBe("/api/x?after=3&token=abc");
  });
  it("percent-encodes unusual token characters", () => {
    expect(withTokenQuery("/api/x", "a b&c")).toBe("/api/x?token=a%20b%26c");
  });
  it("leaves the URL alone when there is no token", () => {
    expect(withTokenQuery("/api/x", null)).toBe("/api/x");
  });
});

describe("wsProtocols (token travels in Sec-WebSocket-Protocol, never the URL)", () => {
  it("offers the protocol alone when there is no token", () => {
    expect(wsProtocols(null)).toEqual([WS_PROTOCOL]);
  });

  it.each(["abc123", "operator secret, with spaces", "ünïcode-tøken", "a".repeat(64)])(
    "encodes %j so the server decodes exactly the same token and the browser accepts the value",
    (token) => {
      const protocols = wsProtocols(token);
      expect(protocols[0]).toBe(WS_PROTOCOL);
      const offered = protocols[1] ?? "";
      expect(offered.startsWith(WS_TOKEN_PREFIX)).toBe(true);
      // RFC 6455 subprotocol values are RFC 7230 tokens: no spaces, commas or quotes.
      expect(offered).toMatch(/^[A-Za-z0-9._-]+$/);
      expect(decodeWsToken(offered.slice(WS_TOKEN_PREFIX.length))).toBe(token);
    },
  );

  it("is accepted end to end by the server's upgrade check", () => {
    const cfg = { host: "127.0.0.1", port: 4310, token: "operator secret, with spaces" };
    const headers = { host: "127.0.0.1:4310", origin: "http://127.0.0.1:4310", "sec-websocket-protocol": wsProtocols(cfg.token).join(", ") };
    expect(checkUpgrade(headers, cfg)).toEqual({ ok: true });
    expect(checkUpgrade({ ...headers, "sec-websocket-protocol": wsProtocols("wrong").join(", ") }, cfg)).toMatchObject({ ok: false, status: 401 });
  });
});
