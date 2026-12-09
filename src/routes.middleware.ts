import type { IncomingMessage, ServerResponse } from 'node:http'
import { Inject, Injectable, type NestMiddleware } from '@nestjs/common'
import { CallbackError } from '@ssojet/server-js'
import { CALLBACK_PATH, LOGIN_PATH, LOGOUT_PATH, SESSION_PATH } from './constants.js'
import {
  clearSessionHeaders,
  clearTransactionHeader,
  readSessionCookie,
  sessionCookieHeaders,
  TX_COOKIE,
  transactionCookieHeader,
} from './cookies.js'
import { appendSetCookie, parseCookies, requestUrl, sendJson, sendRedirect } from './http.js'
import { SSOJetService } from './ssojet.service.js'
import type { SessionResponse } from './types.js'

/**
 * Query params forwarded from /auth/login to SSOJet. `connection_id` sends the
 * user straight to one identity provider; `login_hint` routes by email domain.
 */
const FORWARDED_PARAMS = ['connection_id', 'connection', 'organization', 'login_hint', 'prompt']

/** ID-token claims about the token rather than the user; left out of /auth/session. */
const PROTOCOL_CLAIMS = new Set(['nonce', 'at_hash', 'c_hash', 'auth_time', 'azp', 'sid'])

type Next = (err?: unknown) => void

/** Serves /auth/login, /auth/callback, /auth/logout and /auth/session. */
@Injectable()
export class SSOJetRoutesMiddleware implements NestMiddleware {
  constructor(@Inject(SSOJetService) private readonly ssojet: SSOJetService) {}

  async use(req: IncomingMessage, res: ServerResponse, next: Next): Promise<void> {
    const url = requestUrl(req)
    switch (url.pathname) {
      case LOGIN_PATH:
        return this.login(url, res)
      case CALLBACK_PATH:
        return this.callback(req, url, res)
      case LOGOUT_PATH:
        return this.logout(req, url, res)
      case SESSION_PATH:
        return this.session(req, res)
      default:
        return next()
    }
  }

  private async login(url: URL, res: ServerResponse): Promise<void> {
    const returnTo = url.searchParams.get('returnTo')
    const authorizationParams: Record<string, string> = {}
    for (const key of FORWARDED_PARAMS) {
      const v = url.searchParams.get(key)
      if (v !== null) authorizationParams[key] = v
    }
    const { authorizationUrl, transactionCookie } = await this.ssojet.client.startLogin({
      ...(returnTo ? { returnTo } : {}),
      ...(Object.keys(authorizationParams).length ? { authorizationParams } : {}),
    })
    appendSetCookie(res, [transactionCookieHeader(transactionCookie, this.ssojet.secureCookies)])
    sendRedirect(res, authorizationUrl)
  }

  private async callback(req: IncomingMessage, url: URL, res: ServerResponse): Promise<void> {
    const cookies = parseCookies(req)
    const secure = this.ssojet.secureCookies
    const q = (k: string) => url.searchParams.get(k) ?? undefined
    try {
      const { sessionCookie, returnTo } = await this.ssojet.client.handleCallback({
        code: q('code'),
        state: q('state'),
        transactionCookie: cookies.get(TX_COOKIE),
        error: q('error'),
        error_description: q('error_description'),
      })
      appendSetCookie(res, [
        ...sessionCookieHeaders(sessionCookie, cookies, {
          secure,
          ttlSec: this.ssojet.client.config.sessionTtlSec,
        }),
        clearTransactionHeader(secure),
      ])
      sendRedirect(res, returnTo)
    } catch (err) {
      // Never echo IdP-supplied text: error_description is attacker-controllable.
      appendSetCookie(res, [clearTransactionHeader(secure)])
      sendJson(res, err instanceof CallbackError ? 400 : 500, { error: 'authentication_failed' })
    }
  }

  private async logout(req: IncomingMessage, url: URL, res: ServerResponse): Promise<void> {
    const cookies = parseCookies(req)
    const secure = this.ssojet.secureCookies
    let idToken: string | undefined
    const cookie = readSessionCookie(cookies)
    if (cookie) {
      try {
        idToken = (await this.ssojet.client.readSession(cookie)).idToken
      } catch {
        /* signed out already */
      }
    }
    const returnTo = url.searchParams.get('returnTo')
    const { redirectTo } = await this.ssojet.client.logout({
      ...(returnTo ? { returnTo } : {}),
      ...(idToken ? { idToken } : {}),
    })
    appendSetCookie(res, [...clearSessionHeaders(cookies, secure), clearTransactionHeader(secure)])
    sendRedirect(res, redirectTo)
  }

  /**
   * Who is signed in, for browser apps such as @ssojet/react. Always 200 JSON,
   * never a token, never cached.
   */
  private async session(req: IncomingMessage, res: ServerResponse): Promise<void> {
    res.setHeader('cache-control', 'no-store, max-age=0')
    res.setHeader('pragma', 'no-cache')
    res.setHeader('vary', 'Cookie')
    if (req.method !== 'GET' && req.method !== 'HEAD') {
      res.setHeader('allow', 'GET, HEAD')
      return sendJson(res, 405, { error: 'method_not_allowed' })
    }
    const state = await this.ssojet.getAuthState(req)
    let body: SessionResponse = { isAuthenticated: false, user: null }
    if (state.session) {
      const user = state.session.user
      const claims: Record<string, unknown> = {}
      for (const [k, v] of Object.entries(user)) if (!PROTOCOL_CLAIMS.has(k)) claims[k] = v
      body = {
        isAuthenticated: true,
        user: {
          sub: user.sub,
          ...(typeof user.email === 'string' ? { email: user.email } : {}),
          ...(typeof user.name === 'string' ? { name: user.name } : {}),
          claims,
        },
        expiresAt: state.session.expiresAt,
      }
    }
    sendJson(res, 200, body, req.method === 'HEAD')
  }
}
