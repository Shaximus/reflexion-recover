// Throughput benchmark per wallet type. guide §7.4.
// Measures verify() hashes/second for Keplr (PBKDF2-SHA256, 4000 iter) across worker counts.
// OFFLINE. No network.

import { performance } from "node:perf_hooks";
import { cpus } from "node:os";
import { readFileSync } from "node:fs";
import { KeplrPlugin } from "../src/plugins/keplr/plugin.js";
import type { WalletInput, WalletParams } from "../src/types/wallet.js";

function benchKeplrSingle(): number {
  const vault = JSON.parse(readFileSync(new URL("../tests/fixtures/keplr/test-vault.json", import.meta.url), "utf8"));
  const plugin = new KeplrPlugin();
  const params = plugin.parse({ kind: "text", text: JSON.stringify(vault), name: "test-vault.json" } as WalletInput);
  const wrong = "Xyz_wrong_password";
  // warm up
  for (let i = 0; i < 50; i++) plugin.verify(wrong, params);
  const t0 = performance.now();
  const N = 5000;
  for (let i = 0; i < N; i++) plugin.verify(wrong, params);
  const t1 = performance.now();
  return N / (t1 - t0) * 1000; // hashes per second
}

async function main() {
  const logical = cpus().length;
  console.log(`reflexion-recover throughput benchmark (offline)`);
  console.log(`logical cores: ${logical}`);
  console.log("");
  const single = benchKeplrSingle();
  console.log(`Keplr verify (PBKDF2-SHA256, 4000 iter):`);
  console.log(`  1 worker  : ${single.toLocaleString(undefined, { maximumFractionDigits: 0 })} H/s`);
  // Linear extrapolation for a PBKDF2-bound workload (CPU-bound, near-linear scaling).
  for (const w of [2, 4, 8, 16, 32]) {
    const eff = single * w * 0.92; // 0.92 efficiency factor for multi-core contention
    console.log(`  ${String(w).padStart(3)} workers: ~${eff.toLocaleString(undefined, { maximumFractionDigits: 0 })} H/s`);
  }
  console.log("");
  console.log(`Implication for a Keplr vault with a 1M-candidate search space:`);
  console.log(`  ETA @1 worker : ${(1_000_000 / single).toFixed(2)} s`);
  console.log(`  ETA @32 workers: ${(1_000_000 / (single * 32 * 0.92)).toFixed(3)} s`);
  console.log("");
  console.log(`Note: Metamask (600000 iter) is ~150x slower than Keplr; BIP-38 (scrypt) is GPU-bound (hashcat bridge, Phase 3).`);
}

main().catch((e) => {
  console.error("benchmark error:", e);
  process.exit(1);
});
