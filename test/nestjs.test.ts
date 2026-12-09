import type { INestApplication } from '@nestjs/common'
import { clearDiscoveryCache, clearJwksCache } from '@ssojet/server-js'
import request from 'supertest'
import { afterEach, beforeEach, describe, expect, it } from 'vitest'
import { type Adapter, APP, Browser, createApp } from './fixtures/app.js'
import {
  ACCESS_TOKEN,
  CLIENT_ID,
  ISSUER,
  installMockIdp,
  type MockIdp,
  REFRESH_TOKEN,
  USER,
} from './fixtures/idp.js'

let idp: MockIdp
let app: INestApplication | undefined

beforeEach(async () => {
  clearDiscoveryCache()
  clearJwksCache()
  idp = await installMockIdp()
})
afterEach(async () => {
  await app?.close()
  app = undefined
  idp.restore()
})

const setCookies = (res: { headers: Record<string, unknown> }): string[] =>
  [(res.headers['set-cookie'] as string[] | string | undefined) ?? []].flat()

describe.each<Adapter>(['express', 'fastify'])('%s', (adapter) => {
  describe('login', () => {
    it('redirects to SSOJet with PKCE, state and nonce, and sets a short-lived httpOnly transaction cookie', async () => {
      app = await createApp(adapter)
      const res = await request(app.getHttpServer()).get('/auth/login')
      expect(res.status).toBe(302)
      const url = new URL(res.headers.location as string)
      expect(url.origin + url.pathname).toBe(`${ISSUER}authorize`)
      const q = url.searchParams
      expect(q.get('client_id')).toBe(CLIENT_ID)
      expect(q.get('redirect_uri')).toBe(`${APP}/auth/callback`)
      expect(q.get('response_type')).toBe('code')
      expect(q.get('code_challenge_method')).toBe('S256')
      expect(q.get('code_challenge')).toMatch(/^[\w-]{43}$/)
      expect(q.get('state')).toBeTruthy()
      expect(q.get('nonce')).toBeTruthy()
      const tx = setCookies(res).find((c) => c.startsWith('__ssojet_tx='))!
      expect(tx).toMatch(/HttpOnly/)
      expect(tx).toMatch(/SameSite=Lax/)
      expect(tx).toMatch(/Max-Age=600/)
      expect(tx).not.toMatch(/Secure/) // http APP_BASE_URL in tests
      expect(res.headers['cache-control']).toBe('no-store')
    })

    it('forwards connection_id and login_hint, and nothing it should not', async () => {
      app = await createApp(adapter)
      const res = await request(app.getHttpServer()).get(
        '/auth/login?connection_id=conn_1&login_hint=ada%40acme.test&redirect_uri=https%3A%2F%2Fevil.test&client_id=evil&foo=bar',
      )
      const q = new URL(res.headers.location as string).searchParams
      expect(q.get('connection_id')).toBe('conn_1')
      expect(q.get('login_hint')).toBe('ada@acme.test')
      expect(q.get('redirect_uri')).toBe(`${APP}/auth/callback`)
      expect(q.get('client_id')).toBe(CLIENT_ID)
      expect(q.get('foo')).toBeNull()
    })

    it('completes the round trip: session cookie set, transaction cleared, back to returnTo', async () => {
      app = await createApp(adapter)
      const b = new Browser(app)
      const { callback } = await b.login(idp, '/dashboard?tab=2')
      expect(callback.status).toBe(302)
      expect(callback.headers.location).toBe('/dashboard?tab=2')
      const sc = setCookies(callback)
      const session = sc.find((c) => c.startsWith('__ssojet_session='))!
      expect(session).toMatch(/HttpOnly/)
      expect(session).toMatch(/SameSite=Lax/)
      expect(session).toMatch(/Path=\//)
      expect(sc.some((c) => c.startsWith('__ssojet_tx=;') && /Max-Age=0/.test(c))).toBe(true)
      expect(b.cookies.has('__ssojet_tx')).toBe(false)
    })

    it('never puts a token in a cookie in readable form', async () => {
      app = await createApp(adapter)
      const b = new Browser(app)
      const { callback } = await b.login(idp)
      const all = setCookies(callback).join('\n')
      expect(all).not.toContain(ACCESS_TOKEN)
      expect(all).not.toContain(REFRESH_TOKEN)
      expect(all).not.toContain(USER.email)
      // The value is an encrypted JWE (5 parts, direct AES-GCM), not a readable token.
      const value = b.cookies.get('__ssojet_session')!
      const parts = value.split('.')
      expect(parts).toHaveLength(5)
      const header = JSON.parse(Buffer.from(parts[0]!, 'base64url').toString())
      expect(header.alg).toBe('dir')
      expect(header.enc).toMatch(/GCM$/)
      expect(Buffer.from(parts[3]!, 'base64url').toString()).not.toContain(USER.email)
    })
  })

  describe('callback attacks', () => {
    it('refuses a forged state and signs nobody in', async () => {
      app = await createApp(adapter)
      const b = new Browser(app)
      const start = await b.get('/auth/login')
      const code = idp.codeFor(start.headers.location as string)
      const res = await b.get(`/auth/callback?code=${code}&state=forged`)
      expect(res.status).toBe(400)
      expect(res.body).toEqual({ error: 'authentication_failed' })
      expect(b.cookies.has('__ssojet_session')).toBe(false)
      expect((await b.get('/auth/session')).body.isAuthenticated).toBe(false)
    })

    it('refuses a callback without the transaction cookie (login CSRF)', async () => {
      app = await createApp(adapter)
      const attacker = new Browser(app)
      const start = await attacker.get('/auth/login')
      const authorize = start.headers.location as string
      const state = new URL(authorize).searchParams.get('state')!
      const victim = new Browser(app)
      const res = await victim.get(`/auth/callback?code=${idp.codeFor(authorize)}&state=${state}`)
      expect(res.status).toBe(400)
      expect(victim.cookies.size).toBe(0)
    })

    it('refuses a replayed callback', async () => {
      app = await createApp(adapter)
      const b = new Browser(app)
      const start = await b.get('/auth/login')
      const authorize = start.headers.location as string
      const state = new URL(authorize).searchParams.get('state')!
      const tx = b.cookies.get('__ssojet_tx')!
      const code = idp.codeFor(authorize)
      expect((await b.get(`/auth/callback?code=${code}&state=${state}`)).status).toBe(302)
      const replay = await request(app.getHttpServer())
        .get(`/auth/callback?code=${code}&state=${state}`)
        .set('cookie', `__ssojet_tx=${tx}`)
      expect(replay.status).toBeGreaterThanOrEqual(400)
      expect(
        setCookies(replay).some((c) => c.startsWith('__ssojet_session=') && !/Max-Age=0/.test(c)),
      ).toBe(false)
    })

    it('does not echo identity-provider error text', async () => {
      app = await createApp(adapter)
      const b = new Browser(app)
      const start = await b.get('/auth/login')
      const state = new URL(start.headers.location as string).searchParams.get('state')!
      const res = await b.get(
        `/auth/callback?error=access_denied&error_description=${encodeURIComponent('<script>alert(1)</script>')}&state=${state}`,
      )
      expect(res.status).toBe(400)
      expect(res.text).not.toContain('<script>')
      expect(res.headers['content-type']).toMatch(/application\/json/)
    })

    it.each(['https://evil.test/x', '//evil.test/x', '/\\evil.test', 'javascript:alert(1)'])(
      'keeps an off-site returnTo (%s) on this app',
      async (returnTo) => {
        app = await createApp(adapter)
        const b = new Browser(app)
        const { callback } = await b.login(idp, returnTo)
        expect(callback.status).toBe(302)
        const loc = callback.headers.location as string
        // A path on this app: one leading slash, no scheme, no backslash trick.
        expect(loc).toMatch(/^\/(?![/\\])/)
        expect(new URL(loc, APP).origin).toBe(APP)
      },
    )
  })

  describe('/auth/session', () => {
    it('answers signed out without a cookie, uncacheable', async () => {
      app = await createApp(adapter)
      const res = await request(app.getHttpServer()).get('/auth/session')
      expect(res.status).toBe(200)
      expect(res.body).toEqual({ isAuthenticated: false, user: null })
      expect(res.headers['cache-control']).toBe('no-store, max-age=0')
      expect(res.headers.vary).toMatch(/Cookie/)
    })

    it('returns the user without any token or protocol claim', async () => {
      app = await createApp(adapter)
      const b = new Browser(app)
      await b.login(idp)
      const res = await b.get('/auth/session')
      expect(res.body.isAuthenticated).toBe(true)
      expect(res.body.user).toMatchObject({ sub: USER.sub, email: USER.email, name: USER.name })
      expect(res.body.user.claims.tenant_id).toBe('acme')
      expect(typeof res.body.expiresAt).toBe('number')
      for (const k of ['nonce', 'sid', 'at_hash']) expect(res.body.user.claims[k]).toBeUndefined()
      expect(res.text).not.toContain(ACCESS_TOKEN)
      expect(res.text).not.toContain(REFRESH_TOKEN)
      expect(res.text).not.toContain('eyJ')
    })

    it('treats a tampered cookie as signed out', async () => {
      app = await createApp(adapter)
      const b = new Browser(app)
      await b.login(idp)
      const v = b.cookies.get('__ssojet_session')!
      b.cookies.set('__ssojet_session', `${v.slice(0, -4)}AAAA`)
      expect((await b.get('/auth/session')).body.isAuthenticated).toBe(false)
      expect((await b.get('/me')).status).toBe(401)
    })

    it('rejects a session sealed with another key', async () => {
      app = await createApp(adapter)
      const b = new Browser(app)
      await b.login(idp)
      await app.close()
      app = await createApp(adapter, {
        sessionSecrets: ['a-completely-different-key-0123456789abcdef'],
      })
      const other = new Browser(app)
      other.cookies = b.cookies
      expect((await other.get('/auth/session')).body.isAuthenticated).toBe(false)
    })

    it('405 for POST', async () => {
      app = await createApp(adapter)
      const res = await request(app.getHttpServer()).post('/auth/session')
      expect(res.status).toBe(405)
      expect(res.headers.allow).toBe('GET, HEAD')
    })

    it('HEAD answers with no body', async () => {
      app = await createApp(adapter)
      const res = await request(app.getHttpServer()).head('/auth/session')
      expect(res.status).toBe(200)
      expect(res.text ?? '').toBe('')
    })

    it('splits a large session across cookies and reads it back', async () => {
      idp.extraClaims = {
        groups: Array.from({ length: 150 }, (_, i) => `group-${i}-${'x'.repeat(12)}`),
      }
      app = await createApp(adapter)
      const b = new Browser(app)
      const { callback } = await b.login(idp)
      const names = setCookies(callback)
        .filter((c) => !/Max-Age=0/.test(c))
        .map((c) => c.split('=')[0])
      expect(names).toContain('__ssojet_session.0')
      expect(names).toContain('__ssojet_session.1')
      for (const c of setCookies(callback)) expect(c.split(';')[0]!.length).toBeLessThan(4096)
      const res = await b.get('/auth/session')
      expect(res.body.user.claims.groups).toHaveLength(150)
    })
  })

  describe('guard', () => {
    it('401 JSON for an API call without a session', async () => {
      app = await createApp(adapter)
      const res = await request(app.getHttpServer()).get('/me').set('accept', 'application/json')
      expect(res.status).toBe(401)
      expect(res.body.error ?? res.body.message?.error).toBeDefined()
    })

    it('redirects a browser page request to login and back', async () => {
      app = await createApp(adapter)
      const res = await request(app.getHttpServer()).get('/me?x=1').set('accept', 'text/html')
      expect(res.status).toBe(302)
      expect(res.headers.location).toBe(`/auth/login?returnTo=${encodeURIComponent('/me?x=1')}`)
    })

    it('lets a signed-in user through and provides @CurrentUser', async () => {
      app = await createApp(adapter)
      const b = new Browser(app)
      await b.login(idp)
      const res = await b.get('/me')
      expect(res.status).toBe(200)
      expect(res.body.user.sub).toBe(USER.sub)
      expect(res.body.email).toBe(USER.email)
    })

    it('enforces @ClaimEquals and @ClaimIncludes with 403', async () => {
      app = await createApp(adapter)
      const b = new Browser(app)
      await b.login(idp)
      expect((await b.get('/acme-only')).status).toBe(200)
      expect((await b.get('/globex-only')).status).toBe(403)
      expect((await b.get('/admin')).status).toBe(200)
      expect((await b.get('/owner')).status).toBe(403)
    })

    it('@Public lets anyone in but still knows who is signed in', async () => {
      app = await createApp(adapter)
      expect((await request(app.getHttpServer()).get('/maybe')).body).toEqual({ signedIn: false })
      const b = new Browser(app)
      await b.login(idp)
      expect((await b.get('/maybe')).body).toEqual({ signedIn: true })
    })
  })

  describe('globalGuard', () => {
    it('protects every route unless @Public', async () => {
      app = await createApp(adapter, { globalGuard: true })
      const server = app.getHttpServer()
      expect((await request(server).get('/global/private')).status).toBe(401)
      expect((await request(server).get('/open')).status).toBe(401)
      expect((await request(server).get('/global/public')).status).toBe(200)
      // The auth routes are middleware and stay reachable.
      expect((await request(server).get('/auth/login')).status).toBe(302)
      expect((await request(server).get('/auth/session')).status).toBe(200)
      const b = new Browser(app)
      await b.login(idp)
      expect((await b.get('/global/private')).body).toEqual({ sub: USER.sub })
    })
  })

  describe('getAccessToken', () => {
    it('returns the token without refreshing while it is fresh', async () => {
      app = await createApp(adapter)
      const b = new Browser(app)
      await b.login(idp)
      const res = await b.get('/token')
      expect(res.body).toEqual({ length: ACCESS_TOKEN.length, refreshed: false })
      expect(idp.refreshCount).toBe(0)
      expect(setCookies(res).some((c) => c.startsWith('__ssojet_session'))).toBe(false)
    })

    it('refreshes a token about to expire and rewrites the session cookie', async () => {
      idp.expiresIn = 30 // inside the 60 s refresh window
      app = await createApp(adapter)
      const b = new Browser(app)
      await b.login(idp)
      const before = b.cookies.get('__ssojet_session')
      const res = await b.get('/token')
      expect(res.status).toBe(200)
      expect(res.body.refreshed).toBe(true)
      expect(idp.refreshCount).toBe(1)
      const rewritten = setCookies(res).find((c) => c.startsWith('__ssojet_session='))!
      expect(rewritten).toMatch(/HttpOnly/)
      expect(b.cookies.get('__ssojet_session')).not.toBe(before)
      // The new session is stored: the next call does not refresh again.
      await b.get('/token')
      expect(idp.refreshCount).toBe(1)
    })

    it('401 when the refresh token was revoked', async () => {
      idp.expiresIn = 30
      idp.refreshRevoked = true
      app = await createApp(adapter)
      const b = new Browser(app)
      await b.login(idp)
      const res = await b.get('/token')
      expect(res.status).toBe(401)
      expect(res.text).not.toContain(REFRESH_TOKEN)
    })
  })

  describe('logout', () => {
    it('clears the session and redirects to a same-site returnTo', async () => {
      app = await createApp(adapter)
      const b = new Browser(app)
      await b.login(idp)
      const res = await b.get('/auth/logout?returnTo=%2Fbye')
      expect(res.status).toBe(302)
      expect(res.headers.location).toBe(`${APP}/bye`)
      expect(
        setCookies(res).some((c) => c.startsWith('__ssojet_session=;') && /Max-Age=0/.test(c)),
      ).toBe(true)
      expect((await b.get('/auth/session')).body.isAuthenticated).toBe(false)
      expect((await b.get('/me')).status).toBe(401)
    })

    it('keeps an off-site logout returnTo on this app', async () => {
      app = await createApp(adapter)
      const res = await request(app.getHttpServer()).get(
        '/auth/logout?returnTo=https%3A%2F%2Fevil.test',
      )
      expect(new URL(res.headers.location as string).origin).toBe(APP)
    })
  })

  describe('secure cookies', () => {
    it('marks cookies Secure when APP_BASE_URL is https', async () => {
      app = await createApp(adapter, { appBaseUrl: 'https://app.example.com' })
      const res = await request(app.getHttpServer()).get('/auth/login')
      expect(setCookies(res).find((c) => c.startsWith('__ssojet_tx='))).toMatch(/; Secure/)
    })
  })

  describe('global prefix', () => {
    it('works when the auth routes are excluded from the prefix', async () => {
      app = await createApp(adapter, {}, (a) =>
        a.setGlobalPrefix('api', {
          exclude: ['auth/login', 'auth/callback', 'auth/logout', 'auth/session'],
        }),
      )
      const b = new Browser(app)
      const { callback } = await b.login(idp)
      expect(callback.status).toBe(302)
      expect((await b.get('/api/me')).status).toBe(200)
    })
  })

  it('leaves unrelated routes untouched', async () => {
    app = await createApp(adapter)
    const res = await request(app.getHttpServer()).get('/open')
    expect(res.status).toBe(200)
    expect(res.body).toEqual({ ok: true })
    expect(setCookies(res)).toHaveLength(0)
  })
})
