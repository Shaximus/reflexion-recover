import { defineConfig } from "vitest/config";

export default defineConfig({
  test: {
    include: ["ui/server/**/*.test.ts"],
    hookTimeout: 60000,
    testTimeout: 30000,
  },
});
