import type { IncomingMessage, ServerResponse } from 'node:http'
import { Inject, Injectable, type NestMiddleware, Optional } from '@nestjs/common'
import { CallbackError } from '@ssojet/server-js'
import {
  CALLBACK_PATH,
  LOGIN_PATH,
  LOGOUT_PATH,
  SESSION_PATH,
  SSOJET_MODULE_OPTIONS,
} from './constants.js'
import {
  clearSessionHeaders,
  clearTransactionHeader,
  readSessionCookie,
  sessionCookieHeaders,
  TX_COOKIE,
  transactionCookieHeader,
} from './cookies.js'
import { appendSetCookie, parseCookies, requestUrl, sendJson, sendRedirect } from './http.js'
import {
  BodyTooLargeError,
  isAllowedLogoutRequest,
  isFormContentType,
  MAX_LOGOUT_BODY_BYTES,
  parseTrustedOrigins,
  readLimitedBody,
  returnToFromForm,
  warnGetLogoutOnce,
} from './logout.js'
import { SSOJetService } from './ssojet.service.js'
import type { SessionResponse, SSOJetModuleOptions } from './types.js'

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
  private readonly appOrigin: string
  private readonly allowGetLogout: boolean
  private readonly warnOnGetLogout: boolean
  private readonly trustedOrigins: Set<string>

  constructor(
    @Inject(SSOJetService) private readonly ssojet: SSOJetService,
    // Optional so code constructing the middleware by hand keeps compiling.
    @Optional() @Inject(SSOJET_MODULE_OPTIONS) options: SSOJetModuleOptions = {},
  ) {
    this.appOrigin = new URL(ssojet.client.config.appBaseUrl).origin
    this.allowGetLogout = options.logout?.allowGet ?? true
    this.warnOnGetLogout = options.logout?.warnOnGet ?? false
    this.trustedOrigins = parseTrustedOrigins(options.logout?.trustedOrigins)
  }

  async use(req: IncomingMessage, res: ServerResponse, next: Next): Promise<void> {
    const url = requestUrl(req)
    switch (url.pathname) {
      case LOGIN_PATH:
        return this.login(url, res)
      case CALLBACK_PATH:
        return this.callback(req, url, res)
      case LOGOUT_PATH:
        return this.routeLogout(req, url, res)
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

  /**
   * While `logout.allowGet` is true (the default), every method behaves as in
   * earlier releases: POST included, with a 302 and no origin check, because
   * GET leaves logout open to other sites anyway. With `logout.warnOnGet`,
   * GET and HEAD also print a one-time deprecation warning.
   *
   * With `allowGet: false`, GET and HEAD answer 405 and POST becomes the
   * origin-checked logout (see logout.ts). Other methods keep their previous
   * behaviour (a browser cannot send them cross-site without a CORS preflight).
   */
  private async routeLogout(req: IncomingMessage, url: URL, res: ServerResponse): Promise<void> {
    if (req.method === 'POST' && !this.allowGetLogout) return this.postLogout(req, url, res)
    if (req.method === 'GET' || req.method === 'HEAD') {
      if (!this.allowGetLogout) {
        res.setHeader('allow', 'POST')
        res.setHeader('cache-control', 'no-store')
        return sendJson(res, 405, { error: 'method_not_allowed' }, req.method === 'HEAD')
      }
      if (this.warnOnGetLogout) warnGetLogoutOnce()
    }
    return this.logout(req, url.searchParams.get('returnTo'), res, 302)
  }

  /**
   * A refused request gets 403 and its cookies are left untouched. `returnTo`
   * comes from a urlencoded form field, else the query string.
   */
  private async postLogout(req: IncomingMessage, url: URL, res: ServerResponse): Promise<void> {
    res.setHeader('cache-control', 'no-store')
    if (!isAllowedLogoutRequest(req.headers, this.appOrigin, this.trustedOrigins)) {
      return sendJson(res, 403, { error: 'forbidden' })
    }
    let returnTo: string | null | undefined
    if (isFormContentType(req.headers['content-type'])) {
      const parsed = (req as { body?: unknown }).body
      if (parsed && typeof parsed === 'object') {
        // The platform's body parser already read it (Nest's Express default).
        const value = (parsed as Record<string, unknown>).returnTo
        returnTo = typeof value === 'string' ? value : undefined
      } else if (req.readable) {
        try {
          returnTo = returnToFromForm(await readLimitedBody(req, MAX_LOGOUT_BODY_BYTES))
        } catch (err) {
          if (!(err instanceof BodyTooLargeError)) throw err
          res.setHeader('connection', 'close')
          return sendJson(res, 413, { error: 'payload_too_large' })
        }
      }
    }
    return this.logout(req, returnTo ?? url.searchParams.get('returnTo'), res, 303)
  }

  private async logout(
    req: IncomingMessage,
    returnTo: string | null,
    res: ServerResponse,
    status: 302 | 303,
  ): Promise<void> {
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
    const { redirectTo } = await this.ssojet.client.logout({
      ...(returnTo ? { returnTo } : {}),
      ...(idToken ? { idToken } : {}),
    })
    appendSetCookie(res, [...clearSessionHeaders(cookies, secure), clearTransactionHeader(secure)])
    sendRedirect(res, redirectTo, status)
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
