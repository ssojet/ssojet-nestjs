import { Inject, Injectable, UnauthorizedException } from '@nestjs/common'
import { type SSOJetClient, TokenError } from '@ssojet/server-js'
import { SSOJET_CLIENT } from './constants.js'
import { readSessionCookie, sessionCookieHeaders } from './cookies.js'
import { appendSetCookie, parseCookies, rawRequest } from './http.js'
import { resolvedByRequest, SIGNED_OUT, stateByRequest } from './state.js'
import type { SSOJetAuthState } from './types.js'

@Injectable()
export class SSOJetService {
  constructor(@Inject(SSOJET_CLIENT) readonly client: SSOJetClient) {}

  /** True when cookies must carry `Secure` (APP_BASE_URL is https). */
  get secureCookies(): boolean {
    return this.client.config.appBaseUrl.startsWith('https:')
  }

  /**
   * Who is signed in on this request. Reads and decrypts the session cookie
   * once per request. An invalid, expired or other-tenant cookie is "signed out".
   */
  getAuthState(req: unknown): Promise<SSOJetAuthState> {
    const raw = rawRequest(req)
    let pending = stateByRequest.get(raw)
    if (!pending) {
      pending = this.readState(raw)
      stateByRequest.set(raw, pending)
    }
    return pending
  }

  private async readState(raw: Parameters<typeof rawRequest>[0]): Promise<SSOJetAuthState> {
    const r = rawRequest(raw)
    const cookie = readSessionCookie(parseCookies(r))
    let state = SIGNED_OUT
    if (cookie) {
      try {
        const session = await this.client.readSession(cookie)
        state = { isAuthenticated: true, user: session.user, session }
      } catch {
        // Tampered, expired, or sealed for another tenant: treat as signed out.
      }
    }
    resolvedByRequest.set(r, state)
    return state
  }

  /**
   * A valid access token for calling your own APIs, refreshed when it is about
   * to expire. A refresh rewrites the session cookie on `res`, so pass the
   * response (`@Res({ passthrough: true })`). Throws 401 when there is no
   * session or it can no longer be refreshed.
   */
  async getAccessToken(req: unknown, res: unknown): Promise<string> {
    const raw = rawRequest(req)
    const state = await this.getAuthState(req)
    if (!state.session) throw new UnauthorizedException({ error: 'unauthorized' })
    let result: Awaited<ReturnType<SSOJetClient['getAccessToken']>>
    try {
      result = await this.client.getAccessToken(state.session)
    } catch (err) {
      if (err instanceof TokenError) {
        throw new UnauthorizedException({ error: 'session_expired' })
      }
      throw err
    }
    if (result.changed) {
      const sealed = await this.client.sealSession(result.session)
      appendSetCookie(
        res,
        sessionCookieHeaders(sealed, parseCookies(raw), {
          secure: this.secureCookies,
          ttlSec: this.client.config.sessionTtlSec,
        }),
      )
      const next = { isAuthenticated: true, user: result.session.user, session: result.session }
      stateByRequest.set(raw, Promise.resolve(next))
      resolvedByRequest.set(raw, next)
    }
    return result.accessToken
  }
}
