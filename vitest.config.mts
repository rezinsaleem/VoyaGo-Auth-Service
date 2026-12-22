import { defineConfig } from 'vitest/config';

export default defineConfig({
  test: {
    environment: 'node',
    include: ['test/**/*.test.ts'],
    // Sets test env vars before any module (and so src/config/env.ts) loads.
    setupFiles: ['test/setup.ts'],
  },
});
