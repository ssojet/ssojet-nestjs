// The ESM build loads and exposes the public API (NestJS 12 apps are ESM).
import 'reflect-metadata'

const m = await import('../dist/index.js')
for (const name of [
  'SSOJetModule',
  'SSOJetService',
  'SSOJetAuthGuard',
  'Public',
  'CurrentUser',
  'ClaimEquals',
  'ClaimIncludes',
]) {
  if (typeof m[name] !== 'function') {
    console.error(`ESM build is missing ${name}`)
    process.exit(1)
  }
}
console.log('ESM OK')
