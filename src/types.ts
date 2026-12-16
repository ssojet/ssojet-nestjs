import type { ModuleMetadata } from '@nestjs/common'
import type { SessionData, UserClaims } from '@ssojet/server-js'

/**
 * Options for SSOJetModule. Every field is optional; anything omitted is read
 * from the environment. Explicit options always win.
 */
export interface SSOJetModuleOptions {
  /** `SSOJET_DOMAIN`, e.g. `acme.auth.ssojet.com`. */
  domain?: string
  /** `SSOJET_CLIENT_ID`. */
  clientId?: string
  /** `SSOJET_CLIENT_SECRET`. */
  clientSecret?: string
  /** `APP_BASE_URL`: the public origin of this app, e.g. `https://app.example.com`. */
  appBaseUrl?: string
  /** `SSOJET_SESSION_ENCRYPTION_KEY`. Decryption tries each key; encryption uses the first. */
  sessionSecrets?: string[]
  scope?: string
  /** Static authorization parameters merged into every login request. */
  authorizationParams?: Record<string, string>
  clockToleranceSec?: number
  sessionTtlSec?: number
  /**
   * Register SSOJetAuthGuard as a global guard: every route then requires a
   * signed-in user unless it is marked `@Public()`. Default `false`.
   */
  globalGuard?: boolean
  /**
   * Management API credentials (a machine-to-machine application), for
   * organizations, members and invitations through `SSOJetManagement`.
   * Read from `SSOJET_MANAGEMENT_CLIENT_ID`, `SSOJET_MANAGEMENT_CLIENT_SECRET`
   * and optionally `SSOJET_MANAGEMENT_API_URL`. Optional: without them,
   * injecting `SSOJetManagement` still works but every call throws.
   */
  management?: { clientId?: string; clientSecret?: string; apiUrl?: string }
  /** Where unset fields are read from. Default `process.env`. */
  env?: Record<string, string | undefined>
  /** How `/auth/logout` may be called. See {@link SSOJetLogoutOptions}. */
  logout?: SSOJetLogoutOptions
}

/**
 * Options for `/auth/logout`. While `allowGet` is true (the default) the route
 * behaves exactly as in earlier releases for every method. With
 * `allowGet: false`, GET answers 405 and `POST /auth/logout` only accepts
 * requests from the app's own origin or from `trustedOrigins`.
 */
export interface SSOJetLogoutOptions {
  /**
   * Serve `GET /auth/logout` as well. Defaults to `true` so existing logout
   * links keep working. A GET logout can be triggered by another site (for
   * example with an `<img>` tag), so set this to `false` once the app logs out
   * with a POST form; GET then answers `405` with `Allow: POST`.
   * The next major version will default this to `false`.
   */
  allowGet?: boolean
  /**
   * Print a one-time deprecation warning (per process) the first time
   * `GET /auth/logout` is used. Defaults to `false`, so log output is
   * unchanged for existing apps. Set `true` to be reminded to migrate.
   */
  warnOnGet?: boolean
  /**
   * Extra origins allowed to POST `/auth/logout` once `allowGet` is false,
   * for example a browser app on another origin: `['https://app.example.com']`.
   * Exact origins only (`scheme://host[:port]`, no path or trailing slash),
   * https unless the host is localhost. Checked at startup.
   */
  trustedOrigins?: string[]
}

export interface SSOJetModuleAsyncOptions extends Pick<ModuleMetadata, 'imports'> {
  // biome-ignore lint/suspicious/noExplicitAny: mirrors Nest's own useFactory typing
  useFactory: (...args: any[]) => SSOJetModuleOptions | Promise<SSOJetModuleOptions>
  // biome-ignore lint/suspicious/noExplicitAny: mirrors Nest's own inject typing
  inject?: any[]
  /** See SSOJetModuleOptions.globalGuard. Given here because guards are registered before the factory runs. */
  globalGuard?: boolean
}

/** Who is signed in on this request. */
export interface SSOJetAuthState {
  isAuthenticated: boolean
  /** Verified ID-token claims, or null when signed out. */
  user: UserClaims | null
  /** The decrypted session, or null. Holds tokens: never send it to a browser. */
  session: SessionData | null
}

/** Body of GET /auth/session. The same shape in every SSOJet adapter. */
export interface SessionResponse {
  isAuthenticated: boolean
  user: {
    sub: string
    email?: string
    name?: string
    /** Every other ID-token claim about the user. Never a token. */
    claims: Record<string, unknown>
  } | null
  /** Access-token expiry, epoch seconds. Present only when authenticated. */
  expiresAt?: number
}

export type ClaimRule =
  | { kind: 'equals'; claim: string; value: unknown }
  | { kind: 'includes'; claim: string; values: unknown[] }
