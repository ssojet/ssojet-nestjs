import { chunkValue, joinChunks } from '@ssojet/server-js'

/** Same names as @ssojet/hono, so a session is readable by either adapter. */
export const SESSION_COOKIE = '__ssojet_session'
export const TX_COOKIE = '__ssojet_tx'
const TX_MAX_AGE_SEC = 600
const CHUNK = /^__ssojet_session\.(\d+)$/

function serialize(name: string, value: string, maxAge: number, secure: boolean): string {
  return `${name}=${value}; Max-Age=${maxAge}; Path=/; HttpOnly; SameSite=Lax${secure ? '; Secure' : ''}`
}

function expire(name: string, secure: boolean): string {
  return serialize(name, '', 0, secure)
}

function presentChunks(cookies: Map<string, string>): number[] {
  const out: number[] = []
  for (const name of cookies.keys()) {
    const m = CHUNK.exec(name)
    if (m) out.push(Number(m[1]))
  }
  return out
}

export function readSessionCookie(cookies: Map<string, string>): string | undefined {
  const solo = cookies.get(SESSION_COOKIE)
  if (solo !== undefined) return solo
  const parts: string[] = []
  for (let i = 0; ; i++) {
    const part = cookies.get(`${SESSION_COOKIE}.${i}`)
    if (part === undefined) break
    parts.push(part)
  }
  return parts.length ? joinChunks(parts) : undefined
}

/**
 * Set-Cookie values that store `sealed`, splitting it across numbered cookies
 * when it is too large for one, and expiring stale pieces the browser holds.
 */
export function sessionCookieHeaders(
  sealed: string,
  cookies: Map<string, string>,
  opts: { secure: boolean; ttlSec: number },
): string[] {
  const chunks = chunkValue(sealed)
  const present = presentChunks(cookies)
  const out: string[] = []
  if (chunks.length === 1) {
    out.push(serialize(SESSION_COOKIE, chunks[0] as string, opts.ttlSec, opts.secure))
    for (const i of present) out.push(expire(`${SESSION_COOKIE}.${i}`, opts.secure))
    return out
  }
  if (cookies.has(SESSION_COOKIE)) out.push(expire(SESSION_COOKIE, opts.secure))
  chunks.forEach((chunk, i) => {
    out.push(serialize(`${SESSION_COOKIE}.${i}`, chunk, opts.ttlSec, opts.secure))
  })
  for (const i of present) {
    if (i >= chunks.length) out.push(expire(`${SESSION_COOKIE}.${i}`, opts.secure))
  }
  return out
}

export function clearSessionHeaders(cookies: Map<string, string>, secure: boolean): string[] {
  return [
    expire(SESSION_COOKIE, secure),
    ...presentChunks(cookies).map((i) => expire(`${SESSION_COOKIE}.${i}`, secure)),
  ]
}

export function transactionCookieHeader(sealed: string, secure: boolean): string {
  return serialize(TX_COOKIE, sealed, TX_MAX_AGE_SEC, secure)
}

export function clearTransactionHeader(secure: boolean): string {
  return expire(TX_COOKIE, secure)
}
