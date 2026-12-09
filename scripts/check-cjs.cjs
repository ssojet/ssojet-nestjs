// The CommonJS build loads and exposes the public API (NestJS 10/11 apps use require).
require('reflect-metadata')
const m = require('../dist/index.cjs')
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
    console.error(`CJS build is missing ${name}`)
    process.exit(1)
  }
}
if (typeof m.SSOJetModule.forRoot !== 'function') process.exit(1)
console.log('CJS OK')
