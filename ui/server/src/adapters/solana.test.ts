import { describe, expect, it } from "vitest";
import { mkdtempSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { createApp } from "../app.js";
import { loadConfig } from "../config.js";
import { JobRegistry } from "../jobs/registry.js";
import { SseBroadcaster } from "../jobs/broadcaster.js";
import { JobService } from "../jobs/runner.js";
import { SecretVault } from "../secrets/vault.js";
import type { SolanaCommandResult } from "../../../../src/cli/commands/solana.js";

// Provenance: tests/unit/solana.test.ts golden vector — a fixed 32-byte seed
// (000102...1f) whose ed25519 public key was derived with @cosmjs/crypto (the
// same derivation Solana uses). Phantom import format = base58 of the 64-byte
// secret; the address is the base58 pubkey. Composition follows routes/crack.test.ts.

const GOLDEN_SECRET64 = Buffer.from(
  "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f" +
    "03a107bff3ce10be1d70dd18e74bc09967e4d6309ba50d5f1ddc8664125531b8",
  "hex"
);
const GOLDEN_PRIVATE_B58 =
  "1GMkH3brNXiNNs1tiFZHu4yZSRrzJwxi5wB9bHFtMikjwpAW9DMZzU2Pqakc5it8X3N5vPmqdN7KF4CCUpmKhq";
const GOLDEN_ADDRESS_B58 = "FAe4sisG95oZ42w7buUn5qEE4TAnfTTFPiguZUHmhiF";

function compose() {
  const cfg = loadConfig({ token: null, sessionDir: mkdtempSync(join(tmpdir(), "ui-solana-")) });
  const registry = new JobRegistry(cfg.sessionDir);
  const broadcaster = new SseBroadcaster();
  const vault = new SecretVault();
  const svc = new JobService(registry, broadcaster, cfg.sessionDir);
  return { app: createApp(cfg, { jobsService: svc, broadcaster, vault }), cfg };
}

interface SolanaResponse {
  result: Partial<SolanaCommandResult>;
  secrets: { name: string; value: string }[];
}

async function postSolana(app: ReturnType<typeof compose>["app"], body: unknown): Promise<Response> {
  return app.request("/api/sync/solana", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(body),
  });
}

describe("solana sync route (/api/sync/solana)", () => {
  it("golden vector: literal base58 secret → address matches, privateKey secret revealed inline, no-store", async () => {
    const { app } = compose();
    const res = await postSolana(app, { keypair: GOLDEN_PRIVATE_B58 });
    expect(res.status).toBe(200);
    expect(res.headers.get("Cache-Control")).toBe("no-store");
    const body = (await res.json()) as SolanaResponse;
    expect(body.result.ok).toBe(true);
    expect(body.result.address).toBe(GOLDEN_ADDRESS_B58);
    expect(body.result.privateKeyEmitted).toBe(true);
    // The additive privateKey field is split OFF the result into secrets.
    expect(body.result).not.toHaveProperty("privateKey");
    expect(body.secrets).toEqual([{ name: "privateKey", value: GOLDEN_PRIVATE_B58 }]);
  });

  it("keypair input heuristic: an existing keypair.json under the roots is read as a path", async () => {
    const { app } = compose();
    const dir = mkdtempSync(join(tmpdir(), "ui-solana-kp-"));
    const file = join(dir, "keypair.json");
    writeFileSync(file, JSON.stringify(Array.from(GOLDEN_SECRET64)));
    const res = await postSolana(app, { keypair: file });
    expect(res.status).toBe(200);
    const body = (await res.json()) as SolanaResponse;
    expect(body.result.address).toBe(GOLDEN_ADDRESS_B58);
    expect(body.secrets).toEqual([{ name: "privateKey", value: GOLDEN_PRIVATE_B58 }]);
  });

  it("bad keypair material: ok:false result with no secrets (never a 500)", async () => {
    const { app } = compose();
    const res = await postSolana(app, { keypair: "garbage $$$" });
    expect(res.status).toBe(200);
    const body = (await res.json()) as SolanaResponse;
    expect(body.result.ok).toBe(false);
    expect(body.result.error).toMatch(/not a recognizable keypair/i);
    expect(body.secrets).toEqual([]);
  });

  it("rejects invalid params with a clean 400", async () => {
    const { app } = compose();
    const res = await postSolana(app, { out: "keypair.json" });
    expect(res.status).toBe(400);
  });
});
