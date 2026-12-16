import type { IncomingMessage } from 'node:http'
import { PassThrough } from 'node:stream'
import type { INestApplication } from '@nestjs/common'
import { clearDiscoveryCache, clearJwksCache } from '@ssojet/server-js'
import request from 'supertest'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import {
  BodyTooLargeError,
  isSameOriginRequest,
  readLimitedBody,
  resetGetLogoutWarning,
} from '../src/logout.js'
import { type Adapter, APP, Browser, createApp } from './fixtures/app.js'
import { installMockIdp, type MockIdp } from './fixtures/idp.js'

let idp: MockIdp
let app: INestApplication | undefined
let warn: ReturnType<typeof vi.spyOn>

beforeEach(async () => {
  clearDiscoveryCache()
  clearJwksCache()
  idp = await installMockIdp()
  resetGetLogoutWarning()
  warn = vi.spyOn(console, 'warn').mockImplementation(() => {})
})
afterEach(async () => {
  await app?.close()
  app = undefined
  idp.restore()
  warn.mockRestore()
})

const setCookies = (res: { headers: Record<string, unknown> }): string[] =>
  [(res.headers['set-cookie'] as string[] | string | undefined) ?? []].flat()

const sessionCleared = (res: { headers: Record<string, unknown> }) =>
  setCookies(res).some((c) => c.startsWith('__ssojet_session=;') && /Max-Age=0/.test(c))

const cookieOf = (b: Browser) => [...b.cookies].map(([k, v]) => `${k}=${v}`).join('; ')

describe('isSameOriginRequest', () => {
  const origin = 'https://myapp.com'
  it.each([
    [{ 'sec-fetch-site': 'same-origin' }, true],
    [{ 'sec-fetch-site': 'none' }, true],
    [{ 'sec-fetch-site': 'same-site' }, false],
    [{ 'sec-fetch-site': 'cross-site' }, false],
    [{ 'sec-fetch-site': 'cross-site', origin }, false],
    [{ origin }, true],
    [{ origin: 'https://myapp.com:443' }, true],
    [{ origin: 'https://evil.com' }, false],
    [{ origin: 'http://myapp.com' }, false],
    [{ origin: 'null' }, false],
    [{ origin: 'https://evil.com', referer: `${origin}/page` }, false],
    [{ referer: `${origin}/settings?x=1` }, true],
    [{ referer: 'https://evil.com/' }, false],
    [{ referer: 'not a url' }, false],
    [{ origin: [origin, origin] }, false],
    [{}, false],
  ])('%j -> %s', (headers, expected) => {
    expect(isSameOriginRequest(headers, origin)).toBe(expected)
  })
})

describe('readLimitedBody', () => {
  function stream(headers: Record<string, string> = {}) {
    const s = new PassThrough() as PassThrough & { headers: Record<string, string> }
    s.headers = headers
    return s
  }
  const read = (s: ReturnType<typeof stream>, limit: number) =>
    readLimitedBody(s as unknown as IncomingMessage, limit)

  it('reads a body under the limit', async () => {
    const s = stream()
    const body = read(s, 10)
    s.end('abc')
    await expect(body).resolves.toBe('abc')
  })

  it('rejects a declared Content-Length over the limit without reading', async () => {
    await expect(read(stream({ 'content-length': '11' }), 10)).rejects.toBeInstanceOf(
      BodyTooLargeError,
    )
  })

  it('rejects a streamed (chunked) body once it passes the limit', async () => {
    const s = stream()
    const body = read(s, 10)
    s.write('123456')
    s.write('7890123')
    await expect(body).rejects.toBeInstanceOf(BodyTooLargeError)
  })

  it('rejects on a stream error', async () => {
    const s = stream()
    const body = read(s, 10)
    s.destroy(new Error('aborted'))
    await expect(body).rejects.toThrow('aborted')
  })
})

describe.each<Adapter>(['express', 'fastify'])('%s', (adapter) => {
  describe('POST /auth/logout', () => {
    it.each([
      ['Sec-Fetch-Site: same-origin', { 'Sec-Fetch-Site': 'same-origin' }],
      ['Sec-Fetch-Site: none', { 'Sec-Fetch-Site': 'none' }],
      ['a same-origin Origin', { Origin: APP }],
      ['a same-origin Referer', { Referer: `${APP}/account` }],
    ])('logs out and redirects 303 with %s', async (_name, headers) => {
      app = await createApp(adapter)
      const b = new Browser(app)
      await b.login(idp)
      const res = await request(app.getHttpServer())
        .post('/auth/logout')
        .set(headers)
        .set('Cookie', cookieOf(b))
      expect(res.status).toBe(303)
      expect(res.headers.location).toBe(`${APP}/`)
      expect(res.headers['cache-control']).toBe('no-store')
      expect(sessionCleared(res)).toBe(true)
      expect(setCookies(res).some((c) => c.startsWith('__ssojet_tx=;'))).toBe(true)
    })

    it.each([
      ['a cross-site Origin', { Origin: 'https://evil.com' }],
      ['Sec-Fetch-Site: cross-site', { 'Sec-Fetch-Site': 'cross-site' }],
      ['Sec-Fetch-Site: same-site', { 'Sec-Fetch-Site': 'same-site' }],
      ['Origin: null', { Origin: 'null' }],
      ['a cross-site Referer', { Referer: 'https://evil.com/page' }],
      ['no origin headers', {}],
    ])('refuses %s with 403 and leaves the session alone', async (_name, headers) => {
      app = await createApp(adapter)
      const b = new Browser(app)
      await b.login(idp)
      const res = await request(app.getHttpServer())
        .post('/auth/logout')
        .set(headers)
        .set('Cookie', cookieOf(b))
        .type('form')
        .send('returnTo=%2Fbye')
      expect(res.status).toBe(403)
      expect(res.body).toEqual({ error: 'forbidden' })
      expect(res.headers.location).toBeUndefined()
      expect(setCookies(res)).toHaveLength(0)
      expect((await b.get('/auth/session')).body.isAuthenticated).toBe(true)
    })

    it('reads returnTo from a urlencoded form field', async () => {
      app = await createApp(adapter)
      const res = await request(app.getHttpServer())
        .post('/auth/logout')
        .set('Origin', APP)
        .type('form')
        .send('returnTo=%2Fgoodbye')
      expect(res.status).toBe(303)
      expect(res.headers.location).toBe(`${APP}/goodbye`)
    })

    it('reads returnTo from the query string', async () => {
      app = await createApp(adapter)
      const res = await request(app.getHttpServer())
        .post('/auth/logout?returnTo=%2Fgoodbye')
        .set('Origin', APP)
      expect(res.headers.location).toBe(`${APP}/goodbye`)
    })

    it('prefers the form field over the query string', async () => {
      app = await createApp(adapter)
      const res = await request(app.getHttpServer())
        .post('/auth/logout?returnTo=%2Fquery')
        .set('Origin', APP)
        .type('form')
        .send('returnTo=%2Fform')
      expect(res.headers.location).toBe(`${APP}/form`)
    })

    it.each(['https://evil.com', '//evil.com', '/\\evil.com', 'javascript:alert(1)'])(
      'collapses a hostile returnTo (%s) to /',
      async (returnTo) => {
        app = await createApp(adapter)
        const form = await request(app.getHttpServer())
          .post('/auth/logout')
          .set('Origin', APP)
          .type('form')
          .send(new URLSearchParams({ returnTo }).toString())
        expect(form.status).toBe(303)
        expect(form.headers.location).toBe(`${APP}/`)
        const query = await request(app.getHttpServer())
          .post('/auth/logout')
          .query({ returnTo })
          .set('Origin', APP)
        expect(query.headers.location).toBe(`${APP}/`)
      },
    )

    it('accepts an empty body and a non-form body', async () => {
      app = await createApp(adapter)
      const empty = await request(app.getHttpServer()).post('/auth/logout').set('Origin', APP)
      expect(empty.status).toBe(303)
      const json = await request(app.getHttpServer())
        .post('/auth/logout')
        .set('Origin', APP)
        .send({ returnTo: '/ignored' })
      expect(json.status).toBe(303)
      expect(json.headers.location).toBe(`${APP}/`)
    })

    it('caps the form body it reads itself at 4 KB', async () => {
      app = await createApp(adapter)
      const res = await request(app.getHttpServer())
        .post('/auth/logout')
        .set('Origin', APP)
        .type('form')
        .send(`returnTo=%2Fx&pad=${'a'.repeat(5000)}`)
      if (adapter === 'fastify') {
        // Middleware runs before Fastify parses bodies, so the SDK reads it.
        expect(res.status).toBe(413)
        expect(setCookies(res)).toHaveLength(0)
      } else {
        // Nest's Express body parser (100 KB default) already parsed it.
        expect(res.status).toBe(303)
        expect(res.headers.location).toBe(`${APP}/x`)
      }
    })

    it('is served when GET logout is disabled', async () => {
      app = await createApp(adapter, { logout: { allowGet: false } })
      const res = await request(app.getHttpServer()).post('/auth/logout').set('Origin', APP)
      expect(res.status).toBe(303)
    })

    it('works with a global prefix that excludes the auth routes', async () => {
      app = await createApp(adapter, {}, (a) =>
        a.setGlobalPrefix('api', {
          exclude: ['auth/login', 'auth/callback', 'auth/logout', 'auth/session'],
        }),
      )
      const res = await request(app.getHttpServer()).post('/auth/logout').set('Origin', APP)
      expect(res.status).toBe(303)
    })

    it('does not print the GET deprecation warning', async () => {
      app = await createApp(adapter)
      await request(app.getHttpServer()).post('/auth/logout').set('Origin', APP)
      expect(warn).not.toHaveBeenCalled()
    })
  })

  describe('GET /auth/logout', () => {
    it('backward compatibility: still logs out by default', async () => {
      app = await createApp(adapter)
      const b = new Browser(app)
      await b.login(idp)
      const res = await b.get('/auth/logout?returnTo=%2Fbye')
      expect(res.status).toBe(302)
      expect(res.headers.location).toBe(`${APP}/bye`)
      expect(sessionCleared(res)).toBe(true)
    })

    it('answers 405 with Allow: POST when allowGet is false, leaving the session alone', async () => {
      app = await createApp(adapter, { logout: { allowGet: false } })
      const b = new Browser(app)
      await b.login(idp)
      const res = await b.get('/auth/logout')
      expect(res.status).toBe(405)
      expect(res.headers.allow).toBe('POST')
      expect(res.headers.location).toBeUndefined()
      expect(setCookies(res)).toHaveLength(0)
      expect((await b.get('/auth/session')).body.isAuthenticated).toBe(true)
      expect(warn).not.toHaveBeenCalled()
    })

    it('warns once per process, with no user data', async () => {
      app = await createApp(adapter)
      const b = new Browser(app)
      await b.login(idp)
      await b.get('/auth/logout?returnTo=%2Fsecret-path')
      await request(app.getHttpServer()).get('/auth/logout')
      await request(app.getHttpServer()).head('/auth/logout')
      expect(warn).toHaveBeenCalledTimes(1)
      const message = String(warn.mock.calls[0]?.[0])
      expect(message).toContain('[@ssojet/nestjs]')
      expect(message).toContain('deprecated')
      expect(message).toContain('allowGet: false')
      expect(message).not.toContain('secret-path')
      expect(message).not.toContain('__ssojet_session')
    })

    it('can be silenced with warnOnGet: false', async () => {
      app = await createApp(adapter, { logout: { warnOnGet: false } })
      const res = await request(app.getHttpServer()).get('/auth/logout')
      expect(res.status).toBe(302)
      expect(warn).not.toHaveBeenCalled()
    })
  })

  it('keeps other methods (DELETE) logging out as before, without a warning', async () => {
    app = await createApp(adapter, { logout: { allowGet: false } })
    const res = await request(app.getHttpServer()).delete('/auth/logout')
    expect(res.status).toBe(302)
    expect(warn).not.toHaveBeenCalled()
  })
})
