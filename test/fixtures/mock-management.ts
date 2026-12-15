/**
 * An in-memory SSOJet Management API, faithful to core-api's wire behaviour,
 * including its quirks (documented in each branch), so the client is tested
 * against what production does rather than what the docs say.
 */
export const MGMT_URL = 'https://api.ssojet.test/api/v1'
export const MGMT_CLIENT_ID = 'cli_mgmt_test'
export const MGMT_CLIENT_SECRET = 'sk_mgmt_test_secret'

let counter = 0
export const newId = () =>
  (Date.now().toString(16) + (++counter).toString(16).padStart(8, '0')).padStart(24, '0').slice(-24)

interface Membership {
  userId: string
  roleIds: string[]
  status: 'active' | 'pending' | 'revoked'
}
interface InviteRow {
  id: string
  tenantId: string
  email: string
  roleIds: string[]
  secret: string
  sendEmail: boolean
}

export interface MockState {
  roles: { id: string; name: string }[]
  users: { id: string; email: string; first_name?: string; last_name?: string }[]
  tenants: { id: string; name: string; display_name?: string; domains: string[] }[]
  memberships: Map<string, Membership[]>
  invitations: InviteRow[]
  emailsSent: string[]
  tokensIssued: number
  requests: { method: string; path: string; headers: Headers; body?: string }[]
  /** Force the next N API calls to be rate limited. */
  rateLimitNext: number
  /** Revoke every issued token (simulates expiry before expires_in). */
  revokeTokens(): void
}

const err = (status: number, error: string, code: number, description = error) =>
  new Response(JSON.stringify({ error, error_description: description, error_code: code }), {
    status,
    headers: { 'content-type': 'application/json' },
  })
const json = (body: unknown, status = 200) =>
  new Response(JSON.stringify(body), { status, headers: { 'content-type': 'application/json' } })
const HEX = /^[0-9a-f]{24}$/

export function createMockManagement() {
  const ownerRole = { id: newId(), name: 'Owner' }
  const adminRole = { id: newId(), name: 'Admin' }
  const memberRole = { id: newId(), name: 'Member' }
  let validTokens = new Set<string>()

  const state: MockState = {
    roles: [ownerRole, adminRole, memberRole],
    users: [],
    tenants: [],
    memberships: new Map(),
    invitations: [],
    emailsSent: [],
    tokensIssued: 0,
    requests: [],
    rateLimitNext: 0,
    revokeTokens: () => {
      validTokens = new Set()
    },
  }

  const user = (id: string) => state.users.find((u) => u.id === id)
  const tenant = (id: string) => state.tenants.find((t) => t.id === id)
  const members = (tid: string) => state.memberships.get(tid) ?? []

  async function handle(url: URL, init: RequestInit = {}): Promise<Response> {
    const method = (init.method ?? 'GET').toUpperCase()
    const headers = new Headers(init.headers)
    const body = typeof init.body === 'string' ? init.body : undefined
    const path = url.pathname.replace(/^\/api\/v1/, '')
    state.requests.push({ method, path, headers, body })
    const ct = headers.get('content-type')

    if (path === '/oauth2/token' && method === 'POST') {
      // core-api matches the content type exactly; a charset parameter fails.
      if (ct !== 'application/json' && ct !== 'application/x-www-form-urlencoded') {
        return err(400, 'malformed_request', 800)
      }
      const p =
        ct === 'application/json'
          ? JSON.parse(body ?? '{}')
          : Object.fromEntries(new URLSearchParams(body))
      if (p.grant_type !== 'client_credentials') return err(401, 'invalid_grant', 1023)
      if (p.client_id !== MGMT_CLIENT_ID || p.client_secret !== MGMT_CLIENT_SECRET) {
        return err(401, 'invalid_client', 1001)
      }
      if (!['sys_owner', 'sys_admin', 'admin', 'owner', 'read', 'write'].includes(p.scope)) {
        return err(400, 'invalid_scope', 1027)
      }
      const token = `mgmt-token-${++state.tokensIssued}`
      validTokens.add(token)
      return json({ access_token: token, token_type: 'Bearer', expires_in: 604800, scope: p.scope })
    }

    // Everything else is behind AuthMiddleware.
    const auth = headers.get('authorization') ?? ''
    if (!auth) return err(401, 'invalid_token', 1003)
    const parts = auth.split(' ')
    if (parts.length !== 2 || parts[0] !== 'Bearer' || !validTokens.has(parts[1]!)) {
      return err(401, 'invalid_token', 1028)
    }
    if (state.rateLimitNext > 0) {
      state.rateLimitNext--
      return err(401, 'rate_limit_exceeded', 1030) // not 429
    }
    const clientId = url.searchParams.get('client_id')
    if (!clientId) return err(401, 'invalid_client', 1001)
    if (clientId !== MGMT_CLIENT_ID) return err(401, 'invalid_client', 1001)
    let data: Record<string, unknown> = {}
    if (body !== undefined) {
      if (ct !== 'application/json') return err(400, 'invalid_request_body', 807)
      data = JSON.parse(body)
    }

    const userTenants = path.match(/^\/users\/([^/]+)\/tenants$/)
    const tenantPath = path.match(/^\/tenants\/([^/]+)(\/.*)?$/)
    if (path === '/roles' && method === 'GET') {
      return json({
        limit: state.roles.length,
        next_cursor: '',
        roles: state.roles.map((r) => ({ ...r, is_active: true })),
      })
    }
    if (path === '/tenants' && method === 'GET') {
      return json({ limit: 50, next_cursor: '', tenants: [...state.tenants].reverse() })
    }
    if (path === '/tenants' && method === 'POST') {
      const name = String(data.name ?? '')
        .trim()
        .toLowerCase()
      const domains = Array.isArray(data.domains) ? data.domains : []
      if (!name || domains.length === 0) return err(400, 'invalid_request_body', 807)
      if (state.tenants.some((t) => t.name === name)) return err(409, 'tenant_already_exists', 4001)
      if (state.tenants.some((t) => t.domains.some((d) => domains.includes(d)))) {
        return err(409, 'tenant_domain_already_exists', 4009)
      }
      const t = {
        id: newId(),
        name,
        display_name: data.display_name as string | undefined,
        domains,
      }
      state.tenants.push(t)
      const owners = (data.user_ids as string[] | undefined) ?? []
      for (const u of owners) if (!user(u)) return err(401, 'invalid_user_id', 1014)
      state.memberships.set(
        t.id,
        owners.map((userId) => ({ userId, roleIds: [ownerRole.id], status: 'active' })),
      )
      return json(t, 201)
    }
    if (userTenants && method === 'GET') {
      const uid = userTenants[1]!
      if (!HEX.test(uid) || !user(uid)) return err(401, 'invalid_user_id', 1014)
      const list = state.tenants.filter((t) =>
        members(t.id).some((x) => x.userId === uid && x.status !== 'revoked'),
      )
      return json({
        limit: list.length,
        next_cursor: '',
        tenants: list.map(({ id, name, domains }) => ({ id, name, domains })),
      })
    }
    if (tenantPath) {
      const tid = tenantPath[1]!
      const rest = tenantPath[2] ?? ''
      const t = tenant(tid)
      if (!HEX.test(tid) || !t) return err(400, 'invalid_tenant_id', 4004) // never 404
      if (rest === '' && method === 'GET') return json({ ...t, directories_ids: [] })
      if (rest === '/users/list' && method === 'GET') {
        const limit = Number(url.searchParams.get('limit') ?? 50)
        // The cursor is accepted and ignored: every page is page one.
        const page = members(tid)
          .filter((x) => x.status !== 'revoked')
          .slice(0, limit)
        return json({
          limit,
          next_cursor: page.length === limit ? page[page.length - 1]!.userId : '',
          users: page.map((x) => ({
            ...user(x.userId),
            source: 'sso',
            tenants: [
              {
                tenant_id: tid,
                tenant_name: t.name,
                status: x.status,
                roles: x.roleIds.map((rid) => ({
                  role_id: rid,
                  role_name: state.roles.find((r) => r.id === rid)?.name,
                })),
              },
            ],
          })),
        })
      }
      if (rest === '/users' && method === 'POST') {
        const ids = (data.user_ids as string[]) ?? []
        if (ids.length === 0) return err(401, 'invalid_user_id', 1014)
        for (const u of ids) {
          if (!user(u)) return err(401, 'invalid_user_id', 1014)
          if (members(tid).some((x) => x.userId === u && x.status !== 'revoked'))
            return err(400, 'user_already_exists', 4005)
        }
        state.memberships.set(tid, [
          ...members(tid),
          ...ids.map((userId) => ({ userId, roleIds: [], status: 'active' as const })),
        ])
        return json({ is_added: true })
      }
      if (rest === '/users' && method === 'DELETE') {
        const ids = (data.user_ids as string[]) ?? []
        for (const u of ids) {
          // core-api dereferences a nil profile for an unknown user and the
          // connection drops (tenantLogic.go:1097).
          if (!user(u)) throw new TypeError('fetch failed: socket hang up')
          const ms = members(tid)
          const row = ms.find((x) => x.userId === u && x.status !== 'revoked')
          if (!row) return err(401, 'invalid_user_id', 1014)
          const owners = ms.filter((x) => x.status === 'active' && x.roleIds.includes(ownerRole.id))
          if (row.roleIds.includes(ownerRole.id) && owners.length === 1) {
            // Plain text, not the JSON error shape.
            return new Response(
              'A tenant must keep at least one owner; you cannot remove the last owner.',
              { status: 409 },
            )
          }
          state.memberships.set(
            tid,
            ms.filter((x) => x !== row),
          )
          state.invitations = state.invitations.filter(
            (i) => !(i.tenantId === tid && i.email === user(u)!.email),
          )
        }
        return json({ is_deleted: true })
      }
      if (rest === '/invitations' && method === 'POST') {
        const invitee = data.invitee as { email?: string } | undefined
        const inviter = data.inviter as { email?: string } | undefined
        if (!invitee?.email) return err(400, 'invitee_email_required', 800)
        if (!inviter?.email) return err(400, 'inviter_email_required', 800)
        const roleIds = (data.role_ids as string[]) ?? []
        if (roleIds.length === 0 || roleIds.some((r) => !state.roles.some((x) => x.id === r))) {
          return err(400, 'role_id_not_valid', 2504)
        }
        const existing = state.users.find((u) => u.email === invitee.email)
        if (
          existing &&
          members(tid).some((x) => x.userId === existing.id && x.status === 'active')
        ) {
          return err(400, 'user_already_exists', 4005)
        }
        const row: InviteRow = {
          id: newId(),
          tenantId: tid,
          email: invitee.email,
          roleIds,
          secret: newId(),
          sendEmail: data.send_invitation_email === true, // defaults to false
        }
        state.invitations.push(row)
        if (row.sendEmail) state.emailsSent.push(row.email)
        return json(inviteResponse(row, invitee, inviter), 201)
      }
      if (rest === '/invitations' && method === 'GET') {
        const status = url.searchParams.get('status')
        if (!status || !['pending', 'accepted', 'expired', 'revoked'].includes(status)) {
          return err(400, 'invalid_status', 800)
        }
        // The status is validated, then ignored: always pending.
        const list = state.invitations.filter((i) => i.tenantId === tid).reverse()
        return json({
          limit: Number(url.searchParams.get('limit') ?? 10),
          next_cursor: '',
          invitation: list.map((i) => ({
            id: i.id,
            email: i.email,
            roles: i.roleIds.map((r) => ({
              role_id: r,
              role_name: state.roles.find((x) => x.id === r)?.name,
            })),
            status: 'pending',
            created_at: '2026-12-15T00:00:00Z',
          })),
        })
      }
      if (rest === '/invitations/resend' && method === 'POST') {
        const row = state.invitations.find((i) => i.id === data.invitation_id)
        if (!row) return err(404, 'invalid_invitation_id', 1016)
        if (row.tenantId !== tid) return err(400, 'invitation_link_is_invalid', 1032)
        row.secret = newId()
        state.emailsSent.push(row.email) // always sends
        return json(inviteResponse(row, { email: row.email }, { email: 'inviter@unknown' }))
      }
      if (rest === '/invitations' && method === 'DELETE') {
        const iid = url.searchParams.get('invitation_id')
        const row = state.invitations.find((i) => i.id === iid && i.tenantId === tid)
        if (!row) return err(404, 'invalid_invitation_id', 1016)
        state.invitations = state.invitations.filter((i) => i !== row)
        return json({ is_deleted: true })
      }
    }
    return err(404, 'not_found', 404)
  }

  function inviteResponse(row: InviteRow, invitee: unknown, inviter: unknown) {
    return {
      invitee,
      inviter,
      invitation_id: row.id,
      expires_at: '2026-12-22T00:00:00Z',
      invitation_url: `https://acme.auth.ssojet.test/invite?token=${row.secret}`,
      tenant_id: row.tenantId,
      role_ids: row.roleIds,
      send_invitation_email: row.sendEmail,
      created_at: '2026-12-15T00:00:00Z',
    }
  }

  function install(): () => void {
    const real = globalThis.fetch
    globalThis.fetch = (async (input: string | URL | Request, init?: RequestInit) => {
      const url = new URL(typeof input === 'string' || input instanceof URL ? input : input.url)
      if (!url.href.startsWith(MGMT_URL.replace('/api/v1', ''))) return real(input, init)
      return handle(url, init)
    }) as typeof fetch
    return () => {
      globalThis.fetch = real
    }
  }

  /** Seeds a tenant with an owner and returns their ids. */
  function seed() {
    const owner = { id: newId(), email: 'ada@acme.test', first_name: 'Ada', last_name: 'Lovelace' }
    const member = { id: newId(), email: 'bob@acme.test', first_name: 'Bob' }
    state.users.push(owner, member)
    const t = { id: newId(), name: 'acme', display_name: 'Acme', domains: ['acme.test'] }
    state.tenants.push(t)
    state.memberships.set(t.id, [
      { userId: owner.id, roleIds: [ownerRole.id], status: 'active' },
      { userId: member.id, roleIds: [memberRole.id], status: 'active' },
    ])
    return {
      tenantId: t.id,
      ownerId: owner.id,
      memberId: member.id,
      ownerRole,
      adminRole,
      memberRole,
    }
  }

  return { state, install, seed, handle }
}
