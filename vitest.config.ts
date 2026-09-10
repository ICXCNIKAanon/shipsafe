import { defineConfig } from 'vitest/config';

export default defineConfig({
  test: {
    globals: true,
    environment: 'node',
    include: ['tests/**/*.test.ts'],
    pool: 'forks',
    maxWorkers: 2, // Bound memory for the large built-in rule corpus.
    coverage: {
      provider: 'v8',
      include: ['src/**/*.ts'],
    },
  },
});
