import { defineConfig } from 'vitest/config'

export default defineConfig({
  test: {
    environment: 'node',
    setupFiles: ['test/setup.ts'],
    // Each file installs its own fetch mock; keep files isolated.
    pool: 'forks',
  },
})
