import type { IncomingMessage, ServerResponse } from 'node:http'

/**
 * NestJS hands guards and controllers the framework's objects (an Express
 * request, or a Fastify request with `.raw`), and middleware the Node ones.
 * Everything here works on the Node objects, so Express and Fastify behave the same.
 */
export function rawRequest(req: unknown): IncomingMessage {
  const r = req as { raw?: IncomingMessage }
  return r.raw && typeof r.raw === 'object' && 'headers' in r.raw ? r.raw : (req as IncomingMessage)
}

export function parseCookies(req: IncomingMessage): Map<string, string> {
  const out = new Map<string, string>()
  const header = req.headers.cookie
  if (!header) return out
  for (const part of header.split(';')) {
    const eq = part.indexOf('=')
    if (eq === -1) continue
    const name = part.slice(0, eq).trim()
    if (!name || out.has(name)) continue
    let value = part.slice(eq + 1).trim()
    if (value.startsWith('"') && value.endsWith('"')) value = value.slice(1, -1)
    try {
      value = decodeURIComponent(value)
    } catch {
      /* keep the raw value */
    }
    out.set(name, value)
  }
  return out
}

/** Path and query of the request as the client sent it (Express may strip a mount path from `url`). */
export function requestUrl(req: IncomingMessage): URL {
  const path = (req as { originalUrl?: string }).originalUrl ?? req.url ?? '/'
  return new URL(path, 'http://localhost')
}

/**
 * Adds Set-Cookie headers without dropping ones already set. Accepts a Node
 * response, an Express response, or a Fastify reply.
 */
export function appendSetCookie(res: unknown, cookies: string[]): void {
  if (cookies.length === 0) return
  const reply = res as { raw?: ServerResponse; header?: (k: string, v: string) => unknown }
  if (reply.raw && typeof reply.header === 'function') {
    // Fastify keeps its own header store and appends repeated set-cookie values.
    for (const c of cookies) reply.header('set-cookie', c)
    return
  }
  const node = res as ServerResponse
  const prev = node.getHeader('set-cookie')
  const list = prev === undefined ? [] : Array.isArray(prev) ? prev : [String(prev)]
  node.setHeader('set-cookie', [...list, ...cookies])
}

/** Sets one header on a Node/Express response or a Fastify reply. */
export function setHeader(res: unknown, name: string, value: string): void {
  const reply = res as { raw?: ServerResponse; header?: (k: string, v: string) => unknown }
  if (reply.raw && typeof reply.header === 'function') {
    reply.header(name, value)
    return
  }
  ;(res as ServerResponse).setHeader(name, value)
}

export function sendRedirect(res: ServerResponse, location: string, status = 302): void {
  res.statusCode = status
  res.setHeader('location', location)
  res.setHeader('cache-control', 'no-store')
  res.end()
}

export function sendJson(res: ServerResponse, status: number, body: unknown, head = false): void {
  res.statusCode = status
  res.setHeader('content-type', 'application/json; charset=utf-8')
  res.end(head ? undefined : JSON.stringify(body))
}
