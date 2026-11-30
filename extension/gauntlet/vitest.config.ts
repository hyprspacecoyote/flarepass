import { defineConfig } from "vitest/config";

export default defineConfig({
  test: {
    include: ["gauntlet/**/*.e2e.ts"],
    testTimeout: 15 * 60_000,
    hookTimeout: 5 * 60_000,
    fileParallelism: false,
    reporters: ["default"],
  },
});
