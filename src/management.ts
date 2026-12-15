import type { Provider } from '@nestjs/common'
import { ConfigError, SSOJetManagement } from '@ssojet/server-js'
import { resolveManagementInput } from './config.js'
import { SSOJET_MODULE_OPTIONS } from './constants.js'
import type { SSOJetModuleOptions } from './types.js'

/**
 * Provides `SSOJetManagement` (from @ssojet/server-js) for injection. Without
 * management credentials the app still boots, and every call explains what
 * to set: most apps never use the Management API.
 */
export const managementProvider: Provider = {
  provide: SSOJetManagement,
  inject: [SSOJET_MODULE_OPTIONS],
  useFactory: (options: SSOJetModuleOptions) => {
    const input = resolveManagementInput(options, options.env ?? process.env)
    return input ? new SSOJetManagement(input) : unconfigured()
  },
}

function unconfigured(): SSOJetManagement {
  const fail = () =>
    Promise.reject(
      new ConfigError(
        'SSOJet Management API is not configured: set SSOJET_MANAGEMENT_CLIENT_ID and SSOJET_MANAGEMENT_CLIENT_SECRET.',
      ),
    )
  return new Proxy({} as SSOJetManagement, {
    // Only the client's own methods fail; anything else (Nest lifecycle
    // hooks, `then`) is undefined, so the placeholder is inert.
    get: (_target, prop) =>
      typeof prop === 'string' && prop !== 'constructor' && prop in SSOJetManagement.prototype
        ? fail
        : undefined,
  })
}
