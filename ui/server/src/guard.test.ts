import { describe, expect, it } from "vitest";
import { allowedHostHeaders, checkBrowserOrigin, checkHost, generateToken, isLoopbackHostHeader, redactPath } from "./guard.js";

const cfg = { host: "127.0.0.1", port: 4310 };

describe("generateToken", () => {
  it("returns 256 bits of hex and never repeats", () => {
    const a = generateToken();
    const b = generateToken();
    expect(a).toMatch(/^[0-9a-f]{64}$/);
    expect(a).not.toBe(b);
  });
});

describe("allowedHostHeaders / checkHost (DNS rebinding)", () => {
  it("accepts the loopback spellings of the listening address", () => {
    for (const h of ["127.0.0.1:4310", "localhost:4310", "[::1]:4310", "localhost", "127.0.0.1"]) {
      expect(checkHost(h, cfg).ok, h).toBe(true);
    }
  });

  it.each([
    ["a foreign name", "evil.example"],
    ["a foreign name with the right port", "evil.example:4310"],
    ["a name that merely starts with the loopback address", "127.0.0.1.evil.example:4310"],
    ["the wrong port", "127.0.0.1:9999"],
    ["an empty header", ""],
    ["a missing header", undefined],
  ])("rejects %s", (_why, header) => {
    const v = checkHost(header, cfg);
    expect(v.ok).toBe(false);
    if (!v.ok) {
      expect(v.status).toBe(403);
      expect(v.code).toBe("forbidden-host");
    }
  });

  it("honours extra allowed hosts and then enforces them on non-loopback binds too", () => {
    const lan = { host: "0.0.0.0", port: 4310, allowedHosts: ["ark.lan:4310"] };
    expect(checkHost("ark.lan:4310", lan).ok).toBe(true);
    expect(checkHost("evil.example:4310", lan).ok).toBe(false);
    expect(allowedHostHeaders(lan).has("ark.lan:4310")).toBe(true);
  });

  it("does not guess hostnames on a non-loopback bind with no allow-list (the token is the gate there)", () => {
    expect(checkHost("192.168.2.15:4310", { host: "0.0.0.0", port: 4310 }).ok).toBe(true);
  });
});

describe("isLoopbackHostHeader (the only Hosts that may ever be handed the token)", () => {
  it("accepts the built-in loopback names, with or without the listening port", () => {
    for (const h of ["127.0.0.1:4310", "localhost:4310", "[::1]:4310", "localhost", "LOCALHOST:4310"]) {
      expect(isLoopbackHostHeader(h, 4310), h).toBe(true);
    }
  });
  it("rejects everything else, including names an operator allow-listed for a reverse proxy", () => {
    for (const h of ["proxy.example:4310", "ark.lan:4310", "127.0.0.1:9999", "127.0.0.1.evil.example", "", undefined]) {
      expect(isLoopbackHostHeader(h, 4310), String(h)).toBe(false);
    }
    // allowedHosts widens what the server ANSWERS to, never what receives the token
    expect(checkHost("proxy.example:4310", { host: "127.0.0.1", port: 4310, allowedHosts: ["proxy.example:4310"] }).ok).toBe(true);
    expect(isLoopbackHostHeader("proxy.example:4310", 4310)).toBe(false);
  });
});

describe("checkBrowserOrigin (CSRF + cross-site websocket hijacking)", () => {
  it("lets clients that send neither Origin nor Sec-Fetch-Site through (curl, agents; the token gates them)", () => {
    expect(checkBrowserOrigin({}, cfg).ok).toBe(true);
  });

  it("accepts the UI's own origin", () => {
    for (const origin of ["http://127.0.0.1:4310", "http://localhost:4310"]) {
      expect(checkBrowserOrigin({ origin }, cfg).ok, origin).toBe(true);
    }
  });

  it.each(["https://evil.example", "http://evil.example:4310", "http://127.0.0.1:9999", "null", "http://localhost.evil.example:4310"])(
    "rejects Origin %s",
    (origin) => {
      const v = checkBrowserOrigin({ origin }, cfg);
      expect(v.ok).toBe(false);
      if (!v.ok) expect(v.code).toBe("forbidden-origin");
    },
  );

  it("uses Sec-Fetch-Site: same-origin and none pass, cross-site and same-site do not", () => {
    expect(checkBrowserOrigin({ "sec-fetch-site": "same-origin" }, cfg).ok).toBe(true);
    expect(checkBrowserOrigin({ "sec-fetch-site": "none" }, cfg).ok).toBe(true);
    expect(checkBrowserOrigin({ "sec-fetch-site": "cross-site" }, cfg).ok).toBe(false);
    expect(checkBrowserOrigin({ "sec-fetch-site": "same-site" }, cfg).ok).toBe(false);
  });
});

describe("redactPath", () => {
  it("drops the whole query string so a token can never reach a log", () => {
    expect(redactPath("/api/jobs/1/events?token=SECRET&x=1")).toBe("/api/jobs/1/events");
    expect(redactPath("/api/health")).toBe("/api/health");
  });
});
