import { defineConfig } from "vitest/config";

export default defineConfig({
  test: {
    include: ["bench/**/*.e2e.ts"],
    testTimeout: 30 * 60_000,
    hookTimeout: 10 * 60_000,
    fileParallelism: false,
  },
});
