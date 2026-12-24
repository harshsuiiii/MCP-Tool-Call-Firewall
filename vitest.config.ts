import { defineConfig } from "vitest/config";

export default defineConfig({
  test: {
    include: ["test/**/*.test.ts"],
    // Only here to catch hangs: a slow or throttled machine must not fail the suite.
    testTimeout: 60_000,
    hookTimeout: 60_000,
    // Most tests start three or four Node processes each. More than this at
    // once overloads the machine and causes false timeouts.
    maxWorkers: 3,
    maxConcurrency: 3,
  },
});
