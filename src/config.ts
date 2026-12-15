import { ConfigError, type ManagementConfigInput, type SSOJetConfigInput } from '@ssojet/server-js'
import type { SSOJetModuleOptions } from './types.js'

type Env = Record<string, string | undefined>

/**
 * Merges explicit options with the environment into what SSOJetClient wants.
 * Options win. Anything required and missing everywhere fails at startup,
 * naming the environment variables, so a misconfigured app never boots.
 */
export function resolveConfigInput(options: SSOJetModuleOptions, env: Env): SSOJetConfigInput {
  const domain = options.domain ?? env.SSOJET_DOMAIN
  const clientId = options.clientId ?? env.SSOJET_CLIENT_ID
  const clientSecret = options.clientSecret ?? env.SSOJET_CLIENT_SECRET
  const appBaseUrl = options.appBaseUrl ?? env.APP_BASE_URL
  const sessionSecrets =
    options.sessionSecrets ??
    (env.SSOJET_SESSION_ENCRYPTION_KEY ? [env.SSOJET_SESSION_ENCRYPTION_KEY] : undefined)

  const missing: string[] = []
  if (!domain) missing.push('SSOJET_DOMAIN')
  if (!clientId) missing.push('SSOJET_CLIENT_ID')
  if (!clientSecret) missing.push('SSOJET_CLIENT_SECRET')
  if (!appBaseUrl) missing.push('APP_BASE_URL')
  if (!sessionSecrets || sessionSecrets.length === 0) missing.push('SSOJET_SESSION_ENCRYPTION_KEY')
  if (!domain || !clientId || !clientSecret || !appBaseUrl || !sessionSecrets || missing.length) {
    throw new ConfigError(
      `Missing SSOJet configuration: ${missing.join(', ')}. Set them as environment variables or pass them to SSOJetModule.forRoot().`,
    )
  }

  return {
    domain,
    clientId,
    clientSecret,
    appBaseUrl,
    sessionSecrets,
    ...(options.scope ? { scope: options.scope } : {}),
    ...(options.authorizationParams ? { authorizationParams: options.authorizationParams } : {}),
    ...(options.clockToleranceSec !== undefined
      ? { clockToleranceSec: options.clockToleranceSec }
      : {}),
    ...(options.sessionTtlSec !== undefined ? { sessionTtlSec: options.sessionTtlSec } : {}),
  }
}

/**
 * Management API credentials from options or the environment, or undefined
 * when none are set. Half a configuration fails at startup.
 */
export function resolveManagementInput(
  options: SSOJetModuleOptions,
  env: Env,
): ManagementConfigInput | undefined {
  const clientId = options.management?.clientId ?? env.SSOJET_MANAGEMENT_CLIENT_ID
  const clientSecret = options.management?.clientSecret ?? env.SSOJET_MANAGEMENT_CLIENT_SECRET
  const apiUrl = options.management?.apiUrl ?? env.SSOJET_MANAGEMENT_API_URL
  if (!clientId && !clientSecret) return undefined
  if (!clientId || !clientSecret) {
    throw new ConfigError(
      `Incomplete SSOJet Management API configuration: set both SSOJET_MANAGEMENT_CLIENT_ID and SSOJET_MANAGEMENT_CLIENT_SECRET, or neither.`,
    )
  }
  return { clientId, clientSecret, ...(apiUrl ? { apiUrl } : {}) }
}
