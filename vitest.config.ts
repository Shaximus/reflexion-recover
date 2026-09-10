import { defineConfig } from "vitest/config";

export default defineConfig({
  test: {
    include: ["tests/**/*.test.ts"],
    coverage: {
      provider: "v8",
      include: ["src/**/*.ts"],
    },
    // Security: cracking/decryption runs OFFLINE. Vitest must not touch the network.
    setupFiles: [],
    hookTimeout: 120000,
    testTimeout: 60000,
  },
});
