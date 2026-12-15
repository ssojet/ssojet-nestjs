import { createHash } from 'node:crypto'
import { exportJWK, generateKeyPair, SignJWT } from 'jose'

/**
 * A stand-in for SSOJet, answering the server-side calls (discovery, JWKS,
 * token) by replacing fetch. It checks what the real one checks: client
 * credentials, the PKCE verifier, the redirect URI, and single-use codes.
 */
export const IDP_DOMAIN = 'acme.auth.ssojet.test'
export const ISSUER = `https://${IDP_DOMAIN}/`
export const CLIENT_ID = 'nest-client'
export const CLIENT_SECRET = 'nest-client-secret'
export const ACCESS_TOKEN = 'ACCESS-TOKEN-must-not-reach-the-browser'
export const REFRESH_TOKEN = 'REFRESH-TOKEN-must-not-reach-the-browser'
export const USER = {
  sub: 'user-42',
  email: 'ada@acme.test',
  name: 'Ada Lovelace',
  tenant_id: 'acme',
  roles: ['admin', 'viewer'],
}

export interface MockIdp {
  /** Claims added to the next ID tokens. */
  extraClaims: Record<string, unknown>
  /** expires_in for issued access tokens. */
  expiresIn: number
  /** When true the refresh grant fails (revoked). */
  refreshRevoked: boolean
  refreshCount: number
  tokenRequests: number
  restore(): void
  /** What /authorize would return: a code bound to this login's nonce, PKCE challenge and redirect URI. */
  codeFor(authorizeUrl: string): string
}

export async function installMockIdp(): Promise<MockIdp> {
  const { publicKey, privateKey } = await generateKeyPair('RS256')
  const jwk = { ...(await exportJWK(publicKey)), kid: 'k1', alg: 'RS256', use: 'sig' }
  const used = new Set<string>()
  const real = globalThis.fetch
  const json = (body: unknown, status = 200) =>
    new Response(JSON.stringify(body), { status, headers: { 'content-type': 'application/json' } })

  const idp: MockIdp = {
    extraClaims: {},
    expiresIn: 3600,
    refreshRevoked: false,
    refreshCount: 0,
    tokenRequests: 0,
    restore: () => {
      globalThis.fetch = real
    },
    codeFor(authorizeUrl) {
      const q = new URL(authorizeUrl).searchParams
      return Buffer.from(
        JSON.stringify({
          nonce: q.get('nonce'),
          challenge: q.get('code_challenge'),
          redirectUri: q.get('redirect_uri'),
        }),
      ).toString('base64url')
    },
  }

  const idToken = async (nonce?: string) => {
    const now = Math.floor(Date.now() / 1000)
    return new SignJWT({ ...USER, ...idp.extraClaims, ...(nonce ? { nonce } : {}), sid: 's-1' })
      .setProtectedHeader({ alg: 'RS256', kid: 'k1' })
      .setIssuer(ISSUER)
      .setAudience(CLIENT_ID)
      .setSubject(String(idp.extraClaims.sub ?? USER.sub))
      .setIssuedAt(now)
      .setExpirationTime(now + 3600)
      .sign(privateKey)
  }

  globalThis.fetch = (async (input: string | URL | Request, init?: RequestInit) => {
    const url = new URL(typeof input === 'string' || input instanceof URL ? input : input.url)
    if (url.host !== IDP_DOMAIN) return real(input, init)
    if (url.pathname === '/.well-known/openid-configuration') {
      return json({
        issuer: ISSUER,
        authorization_endpoint: `${ISSUER}authorize`,
        token_endpoint: `${ISSUER}oauth2/token`,
        jwks_uri: `${ISSUER}.well-known/jwks.json`,
      })
    }
    if (url.pathname === '/.well-known/jwks.json') return json({ keys: [jwk] })
    if (url.pathname !== '/oauth2/token') return json({ error: 'not_found' }, 404)

    idp.tokenRequests++
    const form = new URLSearchParams(String(init?.body ?? ''))
    const basic = new Headers(init?.headers).get('authorization')
    const [id, secret] = basic
      ? Buffer.from(basic.replace(/^Basic /, ''), 'base64')
          .toString()
          .split(':')
      : [form.get('client_id'), form.get('client_secret')]
    if (id !== CLIENT_ID || secret !== CLIENT_SECRET) return json({ error: 'invalid_client' }, 401)

    if (form.get('grant_type') === 'refresh_token') {
      if (idp.refreshRevoked || form.get('refresh_token') !== REFRESH_TOKEN) {
        return json({ error: 'invalid_grant' }, 400)
      }
      idp.refreshCount++
      return json({
        access_token: `${ACCESS_TOKEN}-refreshed-${idp.refreshCount}`,
        token_type: 'Bearer',
        expires_in: 3600,
      })
    }
    if (form.get('grant_type') !== 'authorization_code') {
      return json({ error: 'unsupported_grant_type' }, 400)
    }
    const code = form.get('code') ?? ''
    if (used.has(code)) return json({ error: 'invalid_grant' }, 400)
    used.add(code)
    let p: { nonce: string; challenge: string; redirectUri: string }
    try {
      p = JSON.parse(Buffer.from(code, 'base64url').toString())
    } catch {
      return json({ error: 'invalid_grant' }, 400)
    }
    const verifier = form.get('code_verifier') ?? ''
    if (!verifier || createHash('sha256').update(verifier).digest('base64url') !== p.challenge) {
      return json({ error: 'invalid_grant', error_description: 'PKCE failed' }, 400)
    }
    if (form.get('redirect_uri') !== p.redirectUri) {
      return json({ error: 'invalid_grant', error_description: 'redirect_uri mismatch' }, 400)
    }
    return json({
      access_token: ACCESS_TOKEN,
      refresh_token: REFRESH_TOKEN,
      id_token: await idToken(p.nonce),
      token_type: 'Bearer',
      expires_in: idp.expiresIn,
    })
  }) as typeof fetch
  return idp
}
