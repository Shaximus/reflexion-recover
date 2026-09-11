import { describe, it, expect, beforeAll, afterAll } from "vitest";
import { mkdtempSync, writeFileSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

import { generateReport, renderMarkdown, writeReport, calculateFee } from "../../src/report/generator.js";
import { decryptCredentials, verifyPassword, encryptCredentials } from "../../src/report/secure.js";
import type { RecoveryReport } from "../../src/types/report.js";

// A distinctive recovered mnemonic (BIP-39 wordlist) so "no plaintext" is a
// meaningful assertion, not a substring that could appear incidentally.
const MNEMONIC = "legal winner thank year wave sausage worth useful legal news when penny";
const PASSWORD = "correcthorsebatterystaple2024";

/** Set up a mock session dir with non-secret summary files. */
function makeSessionDir(): string {
  const dir = mkdtempSync(join(tmpdir(), "report-sess-"));
  writeFileSync(
    join(dir, "profile.json"),
    JSON.stringify({ clientAlias: "client-01", sessionId: "sess-abc" })
  );
  writeFileSync(
    join(dir, "crack-checkpoint.json"),
    JSON.stringify({ candidatesTested: 1234, updatedAt: "2026-09-10T05:00:00Z", done: true })
  );
  writeFileSync(
    join(dir, "recovery-result.json"),
    JSON.stringify({
      found: true,
      throughput: 500,
      elapsedMs: 2000,
      startTime: "2026-09-10T04:00:00Z",
      endTime: "2026-09-10T05:00:00Z",
      walletType: "keplr",
      verifiedAddress: "cosmos19rl4cm2hmr8afy4kldpxz3fka4jguq0auqdal4",
      recoveredValue: 10000,
      candidatesTested: 1234,
    })
  );
  return dir;
}

describe("fee calculation", () => {
  it("is 15% of recovered value", () => {
    expect(calculateFee(10000, 15, 500)).toBe(1500);
  });
  it("is the $500 minimum when the percentage fee is lower", () => {
    expect(calculateFee(1000, 15, 500)).toBe(500);
  });
  it("is 0 when nothing was recovered", () => {
    expect(calculateFee(0, 15, 500)).toBe(0);
    expect(calculateFee(null, 15, 500)).toBe(0);
  });
});

describe("generateReport", () => {
  let session: string;
  beforeAll(() => {
    session = makeSessionDir();
  });
  afterAll(() => {
    rmSync(session, { recursive: true, force: true });
  });

  it("returns a RecoveryReport with fee/status/audit trail", () => {
    const report = generateReport({
      sessionDir: session,
      protectionPassword: "client-chosen",
      recovered: { password: PASSWORD, mnemonic: MNEMONIC, addresses: ["cosmos19rl4cm2hmr8afy4kldpxz3fka4jguq0auqdal4"] },
      recoveredValue: 10000,
    });

    expect(report.feeCalculation.percentage).toBe(15);
    expect(report.feeCalculation.totalFee).toBe(1500); // 15% of 10000
    expect(report.status).toBe("recovered");
    expect(report.walletType).toBe("keplr");
    expect(report.clientAlias).toBe("client-01");
    expect(report.verifiedAddress).toBe("cosmos19rl4cm2hmr8afy4kldpxz3fka4jguq0auqdal4");

    // audit trail from the non-secret files
    expect(report.auditTrail.candidatesTested).toBe(1234);
    expect(report.auditTrail.throughput).toBe(500);
    expect(report.auditTrail.elapsedMs).toBe(2000);
    expect(report.auditTrail.startTime).toBe("2026-09-10T04:00:00Z");

    // recovered credentials are sealed (encrypted), not null
    expect(report.recoveredCredentials).not.toBeNull();
    expect(report.recoveredCredentials!.ciphertext.length).toBeGreaterThan(0);
  });

  it("does NOT contain the raw mnemonic or password in plaintext (markdown + JSON)", () => {
    const report = generateReport({
      sessionDir: session,
      protectionPassword: "client-chosen",
      recovered: { password: PASSWORD, mnemonic: MNEMONIC },
    });

    const markdown = renderMarkdown(report);
    expect(markdown).not.toContain(MNEMONIC);
    expect(markdown).not.toContain("winner thank year");
    expect(markdown).not.toContain(PASSWORD);
    // The encrypted blob carries base64 — never the raw words.
    expect(markdown).not.toContain(MNEMONIC.split(" ").join(""));

    // The report JSON also must not leak the secret.
    const asJson = JSON.stringify(report);
    expect(asJson).not.toContain(MNEMONIC);
    expect(asJson).not.toContain(PASSWORD);
    expect(asJson).not.toContain("winner thank year");
  });

  it("round-trips: the encrypted payload decrypts back to the mnemonic", () => {
    const report = generateReport({
      sessionDir: session,
      protectionPassword: "client-chosen",
      recovered: { password: PASSWORD, mnemonic: MNEMONIC },
    });
    const enc = report.recoveredCredentials;
    expect(enc).not.toBeNull();

    // Correct password decrypts.
    const decrypted = decryptCredentials(enc!, "client-chosen");
    const payload = JSON.parse(decrypted) as { password: string; mnemonic: string | null };
    expect(payload.mnemonic).toBe(MNEMONIC);
    expect(payload.password).toBe(PASSWORD);

    // The stored verifier hash confirms the chosen password.
    expect(verifyPassword(enc!, "client-chosen")).toBe(true);
    // Wrong password fails GCM auth (throws) and the verifier rejects it.
    expect(verifyPassword(enc!, "nope")).toBe(false);
    expect(() => decryptCredentials(enc!, "nope")).toThrow();
  });

  it("encryptCredentials is a clean round-trip with a fresh salt/iv", () => {
    const a = encryptCredentials("secret", "pw");
    const b = encryptCredentials("secret", "pw");
    // different salt/iv each time -> different ciphertext (not identical).
    expect(a.ciphertext).not.toBe(b.ciphertext);
    expect(decryptCredentials(a, "pw")).toBe("secret");
    expect(decryptCredentials(b, "pw")).toBe("secret");
  });

  it("writeReport leaves NO plaintext key material on disk", () => {
    const report = generateReport({
      sessionDir: session,
      protectionPassword: "client-chosen",
      recovered: { password: PASSWORD, mnemonic: MNEMONIC },
    });
    writeReport(report, session);

    const md = readFileSync(join(session, "recovery-report.md"), "utf8");
    const json = readFileSync(join(session, "recovery-report.json"), "utf8");
    const enc = readFileSync(join(session, "recovery-credentials.enc"), "utf8");

    expect(md).not.toContain(MNEMONIC);
    expect(md).not.toContain(PASSWORD);
    expect(json).not.toContain(MNEMONIC);
    expect(json).not.toContain(PASSWORD);
    expect(enc).not.toContain(MNEMONIC);
    expect(enc).not.toContain(PASSWORD);

    // ...but the .enc decrypts back to the secret (round-trip on disk).
    const encObj = JSON.parse(enc) as RecoveryReport["recoveredCredentials"];
    expect(encObj).not.toBeNull();
    const payload = JSON.parse(decryptCredentials(encObj as NonNullable<RecoveryReport["recoveredCredentials"]>, "client-chosen"));
    expect(payload.mnemonic).toBe(MNEMONIC);
  });

  it("not_recovered status yields no sealed credentials", () => {
    const report = generateReport({
      sessionDir: session,
      protectionPassword: "client-chosen",
      status: "not_recovered",
      recoveredValue: 0,
    });
    expect(report.status).toBe("not_recovered");
    expect(report.recoveredCredentials).toBeNull();
    expect(report.feeCalculation.totalFee).toBe(0);
  });
});
