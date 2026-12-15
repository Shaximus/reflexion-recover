import { defineConfig } from "tsup";

export default defineConfig({
  entry: ["ui/server/src/index.ts"],
  format: ["esm"],
  platform: "node",
  target: "node20",
  outDir: "ui/server/dist",
  bundle: true,
  clean: false,
  sourcemap: true,
});
