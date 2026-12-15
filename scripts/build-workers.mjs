#!/usr/bin/env node
// Emit the four worker sibling files each engine's existsSync guard expects,
// beside the given bundle directory. Worker threads load each emitted bundle
// as ESM; the modules' existing top-level parentPort wiring activates on load.
// Usage: node scripts/build-workers.mjs --outdir <dir>
import { build } from "esbuild";
import { readFileSync } from "node:fs";

const flagIndex = process.argv.indexOf("--outdir");
const outdir = flagIndex !== -1 ? process.argv[flagIndex + 1] : undefined;
if (outdir === undefined) {
  console.error("usage: build-workers.mjs --outdir <dir>");
  process.exit(1);
}

const WORKERS = [
  ["src/crack/worker.ts", "worker.js"],
  ["src/seed-recover/worker.ts", "seed-worker.js"],
  ["src/seed-recover/passphrase-worker.ts", "passphrase-worker.js"],
  ["src/brain-wallet/brain-wallet-worker.ts", "brain-wallet-worker.js"],
];

// Mirror the main tsup bundles' externals policy: package.json dependencies
// stay external and resolve from node_modules at runtime. Inlining them
// instead pulls CJS-conditioned copies (tiny-secp256k1, @noble/hashes,
// libsodium-sumo) whose load-time require() / WASM-file / __dirname reads all
// break inside an ESM bundle.
const { dependencies } = JSON.parse(
  readFileSync(new URL("../package.json", import.meta.url), "utf8")
);
const external = Object.keys(dependencies ?? {}).flatMap((dep) => [
  dep,
  `${dep}/*`,
]);

for (const [entry, outfile] of WORKERS) {
  await build({
    entryPoints: [entry],
    outfile: `${outdir}/${outfile}`,
    bundle: true,
    platform: "node",
    format: "esm",
    target: "node20",
    logLevel: "warning",
    external,
  });
}
console.log(`built ${WORKERS.length} worker bundles into ${outdir}`);
