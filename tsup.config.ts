import { defineConfig } from 'tsup'

export default defineConfig({
  entry: ['src/index.ts'],
  format: ['esm', 'cjs'],
  dts: true,
  clean: true,
  sourcemap: true,
  target: 'node20',
  platform: 'node',
  // NestJS and its peers must be the app's own copy: one DI container, one
  // HttpException class. server-js stays a normal dependency.
  external: [/^@nestjs\//, 'reflect-metadata', 'rxjs', '@ssojet/server-js'],
})
