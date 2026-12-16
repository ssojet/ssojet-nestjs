/**
 * Logout request checks shared by the GET and POST `/auth/logout` routes.
 *
 * POST logout is protected against cross-site request forgery by origin
 * verification, the standard defence described in the OWASP CSRF Prevention
 * Cheat Sheet ("Verifying Origin With Standard Headers" and "Fetch Metadata"):
 *
 * 1. `Sec-Fetch-Site`, set by the browser and not settable by page script.
 *    `same-origin` (a form on this app) and `none` (typed or bookmarked by the
 *    user) are accepted. Any other value (`same-site`, `cross-site`) is
 *    accepted only when `Origin` is one of `logout.trustedOrigins`.
 * 2. Otherwise `Origin`, which must equal the origin of the configured app base
 *    URL or a trusted origin. `Origin: null` (sandboxed frames, some
 *    redirects) is refused.
 * 3. Only when both are absent (older browsers), `Referer` must be on the app
 *    origin or a trusted origin.
 * 4. Anything else is refused with 403 and the session is left untouched.
 *
 * The check applies only once `logout.allowGet` is false. While GET logout is
 * open, a cross-site page can log users out with it anyway, so POST keeps the
 * unchecked behaviour of earlier releases.
 *
 * A logout needs no token or JSON body, so a plain HTML form works.
 */

import type { IncomingMessage } from 'node:http'
import { ConfigError } from '@ssojet/server-js'

/** Largest form body read when looking for `returnTo`. Larger bodies get 413. */
export const MAX_LOGOUT_BODY_BYTES = 4096

/** Thrown by readLimitedBody when the body is larger than the limit. */
export class BodyTooLargeError extends Error {}

/**
 * Reads a small request body as UTF-8 text. Rejects with BodyTooLargeError
 * past `limit` bytes (declared or actual), so a logout POST can never buffer
 * an unbounded body.
 */
export function readLimitedBody(req: IncomingMessage, limit: number): Promise<string> {
  const declared = Number(req.headers['content-length'])
  if (Number.isFinite(declared) && declared > limit) {
    return Promise.reject(new BodyTooLargeError())
  }
  return new Promise((resolve, reject) => {
    const chunks: Buffer[] = []
    let size = 0
    const onData = (chunk: Buffer) => {
      size += chunk.length
      if (size > limit) {
        cleanup()
        reject(new BodyTooLargeError())
        return
      }
      chunks.push(chunk)
    }
    const onEnd = () => {
      cleanup()
      resolve(Buffer.concat(chunks).toString('utf8'))
    }
    const onError = (err: Error) => {
      cleanup()
      reject(err)
    }
    function cleanup() {
      req.off('data', onData)
      req.off('end', onEnd)
      req.off('error', onError)
    }
    req.on('data', onData)
    req.on('end', onEnd)
    req.on('error', onError)
  })
}

type HeaderValue = string | string[] | undefined

function single(value: HeaderValue): string | undefined {
  if (Array.isArray(value)) return value.length === 1 ? value[0] : undefined
  return value
}

function originOf(value: string): string | undefined {
  try {
    return new URL(value).origin
  } catch {
    return undefined
  }
}

const LOOPBACK_HOSTS = new Set(['localhost', '127.0.0.1', '[::1]'])

/**
 * Validates `logout.trustedOrigins` at startup. Each entry must be exactly an
 * origin (`scheme://host[:port]`, no path, trailing slash, query or userinfo),
 * over https unless the host is a loopback name. Throws ConfigError naming
 * the first bad entry.
 */
export function parseTrustedOrigins(list: readonly string[] | undefined): Set<string> {
  const trusted = new Set<string>()
  for (const entry of list ?? []) {
    let url: URL | undefined
    try {
      url = new URL(entry)
    } catch {
      url = undefined
    }
    const ok =
      url !== undefined &&
      url.origin === entry &&
      (url.protocol === 'https:' || (url.protocol === 'http:' && LOOPBACK_HOSTS.has(url.hostname)))
    if (!ok) {
      throw new ConfigError(
        `logout.trustedOrigins: "${entry}" is not an origin (expected scheme://host[:port], https unless localhost)`,
      )
    }
    trusted.add(entry)
  }
  return trusted
}

/**
 * True when a POST logout may proceed: it comes from the app's own origin
 * (`appOrigin`, from `appBaseUrl`) or from one of `trusted`.
 */
export function isAllowedLogoutRequest(
  headers: Record<string, HeaderValue>,
  appOrigin: string,
  trusted: ReadonlySet<string> = new Set(),
): boolean {
  const allowed = (o: string | undefined) => o !== undefined && (o === appOrigin || trusted.has(o))
  const rawOrigin = single(headers.origin)
  // Compared in serialized form, so `https://myapp.com:443` equals `https://myapp.com`.
  const origin = rawOrigin === undefined || rawOrigin === 'null' ? undefined : originOf(rawOrigin)
  const fetchSite = single(headers['sec-fetch-site'])
  if (fetchSite !== undefined) {
    if (fetchSite === 'same-origin' || fetchSite === 'none') return true
    return origin !== undefined && trusted.has(origin)
  }
  if (rawOrigin !== undefined) {
    return allowed(origin)
  }
  const referer = single(headers.referer)
  if (referer !== undefined) {
    return allowed(originOf(referer))
  }
  return false
}

let getWarningShown = false

/**
 * Warns once per process that `GET /auth/logout` is deprecated. Contains no
 * request or user data.
 */
export function warnGetLogoutOnce(): void {
  if (getWarningShown) return
  getWarningShown = true
  console.warn(
    '[@ssojet/nestjs] GET /auth/logout is deprecated and will be disabled by default in the ' +
      'next major version. Log out with a POST form instead, then set ' +
      '`logout: { allowGet: false }` in SSOJetModule options. ' +
      'To hide this message remove `logout: { warnOnGet: true }`.',
  )
}

/** Test hook: forget that the warning was shown. Not exported from the package. */
export function resetGetLogoutWarning(): void {
  getWarningShown = false
}

/**
 * The single `returnTo` value in a urlencoded form body, or undefined when it
 * is absent or repeated (a repeated value is ignored, as on the query string).
 */
export function returnToFromForm(body: string): string | undefined {
  const values = new URLSearchParams(body).getAll('returnTo')
  return values.length === 1 ? values[0] : undefined
}

/** True when the content type is `application/x-www-form-urlencoded`. */
export function isFormContentType(contentType: string | undefined): boolean {
  if (!contentType) return false
  return contentType.split(';')[0]?.trim().toLowerCase() === 'application/x-www-form-urlencoded'
}
