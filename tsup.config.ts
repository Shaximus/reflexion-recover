import { defineConfig } from "tsup";

export default defineConfig({
  entry: ["src/index.ts"],
  // ESM: chalk@5, inquirer@9, ora@8 are ESM-only and break under CJS.
  format: ["esm"],
  target: "node20",
  dts: true,
  clean: true,
  // Single self-contained CLI binary, per guide §3 (tsup/esbuild).
  splitting: false,
  shims: false,
});
