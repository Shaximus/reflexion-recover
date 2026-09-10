import { defineConfig } from "tsup";

export default defineConfig({
  entry: ["src/index.ts"],
  format: ["cjs"],
  target: "node20",
  dts: true,
  clean: true,
  // Single self-contained CLI binary, per guide §3 (tsup/esbuild).
  splitting: false,
  shims: false,
});
