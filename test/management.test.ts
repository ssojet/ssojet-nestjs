import type { INestApplication } from '@nestjs/common'
import { ConfigError, clearDiscoveryCache, clearJwksCache } from '@ssojet/server-js'
import request from 'supertest'
import { afterEach, beforeEach, describe, expect, it } from 'vitest'
import { resolveManagementInput } from '../src/config.js'
import { SSOJetManagement } from '../src/index.js'
import { type Adapter, Browser, createApp } from './fixtures/app.js'
import { installMockIdp, type MockIdp } from './fixtures/idp.js'
import {
  createMockManagement,
  MGMT_CLIENT_ID,
  MGMT_CLIENT_SECRET,
  MGMT_URL,
  newId,
} from './fixtures/mock-management.js'

let idp: MockIdp
let app: INestApplication | undefined
let mgmt: ReturnType<typeof createMockManagement>
let restoreMgmt: () => void
let seed: ReturnType<ReturnType<typeof createMockManagement>['seed']>

const management = { clientId: MGMT_CLIENT_ID, clientSecret: MGMT_CLIENT_SECRET, apiUrl: MGMT_URL }

beforeEach(async () => {
  clearDiscoveryCache()
  clearJwksCache()
  idp = await installMockIdp()
  mgmt = createMockManagement()
  restoreMgmt = mgmt.install()
  seed = mgmt.seed()
})
afterEach(async () => {
  await app?.close()
  app = undefined
  restoreMgmt()
  idp.restore()
})

async function signedInAs(sub: string) {
  idp.extraClaims = { sub }
  const b = new Browser(app!)
  await b.login(idp)
  return b
}

describe('configuration', () => {
  it('boots without management credentials; calls then explain what to set', async () => {
    app = await createApp('express')
    const m = app.get(SSOJetManagement)
    await expect(m.listRoles()).rejects.toThrow(ConfigError)
    await expect(m.listRoles()).rejects.toThrow(/SSOJET_MANAGEMENT_CLIENT_ID/)
  })

  it('refuses half a configuration at startup', () => {
    expect(() => resolveManagementInput({ management: { clientId: MGMT_CLIENT_ID } }, {})).toThrow(
      /SSOJET_MANAGEMENT_CLIENT_SECRET/,
    )
    expect(() => resolveManagementInput({}, { SSOJET_MANAGEMENT_CLIENT_SECRET: 'x' })).toThrow(
      ConfigError,
    )
    expect(resolveManagementInput({}, {})).toBeUndefined()
  })

  it('reads the credentials from the environment', async () => {
    app = await createApp('express', {
      env: {
        SSOJET_MANAGEMENT_CLIENT_ID: MGMT_CLIENT_ID,
        SSOJET_MANAGEMENT_CLIENT_SECRET: MGMT_CLIENT_SECRET,
        SSOJET_MANAGEMENT_API_URL: MGMT_URL,
      },
    })
    await expect(app.get(SSOJetManagement).listRoles()).resolves.toHaveLength(3)
  })
})

describe.each<Adapter>(['express', 'fastify'])('%s: SSOJetTenantAdminGuard', (adapter) => {
  beforeEach(async () => {
    app = await createApp(adapter, { management })
  })

  it('lets an owner in', async () => {
    const b = await signedInAs(seed.ownerId)
    const res = await b.get(`/orgs/${seed.tenantId}/members`)
    expect(res.status).toBe(200)
    expect(res.body).toEqual(['ada@acme.test', 'bob@acme.test'])
  })

  it('refuses a plain member, an outsider and another tenant with 403', async () => {
    const member = await signedInAs(seed.memberId)
    expect((await member.get(`/orgs/${seed.tenantId}/members`)).status).toBe(403)
    const outsider = await signedInAs(newId())
    expect((await outsider.get(`/orgs/${seed.tenantId}/members`)).status).toBe(403)
    const owner = await signedInAs(seed.ownerId)
    expect((await owner.get(`/orgs/${newId()}/members`)).status).toBe(403)
  })

  it('refuses a pending (invited) admin', async () => {
    const pat = { id: newId(), email: 'pat@acme.test' }
    mgmt.state.users.push(pat)
    mgmt.state.memberships
      .get(seed.tenantId)!
      .push({ userId: pat.id, roleIds: [seed.adminRole.id], status: 'pending' })
    const b = await signedInAs(pat.id)
    expect((await b.get(`/orgs/${seed.tenantId}/members`)).status).toBe(403)
  })

  it('refuses a user whose ID is not an SSOJet ID with 403, not an error', async () => {
    const b = await signedInAs('user-42')
    expect((await b.get(`/orgs/${seed.tenantId}/members`)).status).toBe(403)
  })

  it('answers 401 signed out and 400 for a malformed tenant ID', async () => {
    expect((await request(app!.getHttpServer()).get(`/orgs/${seed.tenantId}/members`)).status).toBe(
      401,
    )
    const b = await signedInAs(seed.ownerId)
    expect((await b.get('/orgs/not-an-id/members')).status).toBe(400)
  })

  it('answers 503 when the Management API cannot be reached, and never lets the request through', async () => {
    const b = await signedInAs(seed.ownerId)
    mgmt.state.rateLimitNext = 5
    const res = await b.get(`/orgs/${seed.tenantId}/members`)
    expect(res.status).toBe(503)
    expect(JSON.stringify(res.body)).not.toContain('ada@acme.test')
  })

  it('never sends the management token to the browser', async () => {
    const b = await signedInAs(seed.ownerId)
    const res = await b.get(`/orgs/${seed.tenantId}/members`)
    expect(JSON.stringify(res.headers) + res.text).not.toMatch(/mgmt-token/)
  })
})
