import {
  Controller,
  Get,
  type INestApplication,
  Inject,
  Module,
  Param,
  Req,
  Res,
  UseGuards,
} from '@nestjs/common'
import { NestFactory } from '@nestjs/core'
import { FastifyAdapter } from '@nestjs/platform-fastify'
import request from 'supertest'
import {
  ClaimEquals,
  ClaimIncludes,
  CurrentUser,
  Public,
  SSOJetAuthGuard,
  SSOJetManagement,
  SSOJetModule,
  type SSOJetModuleOptions,
  SSOJetService,
  SSOJetTenantAdminGuard,
} from '../../src/index.js'
import { CLIENT_ID, CLIENT_SECRET, IDP_DOMAIN, type MockIdp } from './idp.js'

export const SECRET = 'nest-test-session-key-0123456789abcdef-xyz'
export const APP = 'http://localhost:3000'

export const baseOptions: SSOJetModuleOptions = {
  domain: IDP_DOMAIN,
  clientId: CLIENT_ID,
  clientSecret: CLIENT_SECRET,
  appBaseUrl: APP,
  sessionSecrets: [SECRET],
  env: {},
}

@Controller()
class TestController {
  constructor(@Inject(SSOJetService) private readonly ssojet: SSOJetService) {}

  @Get('open')
  open() {
    return { ok: true }
  }

  @UseGuards(SSOJetAuthGuard)
  @Get('me')
  me(@CurrentUser() user: unknown, @CurrentUser('email') email: unknown) {
    return { user, email }
  }

  @UseGuards(SSOJetAuthGuard)
  @ClaimEquals('tenant_id', 'acme')
  @Get('acme-only')
  acme() {
    return { ok: true }
  }

  @UseGuards(SSOJetAuthGuard)
  @ClaimEquals('tenant_id', 'globex')
  @Get('globex-only')
  globex() {
    return { ok: true }
  }

  @UseGuards(SSOJetAuthGuard)
  @ClaimIncludes('roles', 'admin')
  @Get('admin')
  admin() {
    return { ok: true }
  }

  @UseGuards(SSOJetAuthGuard)
  @ClaimIncludes('roles', 'admin', 'owner')
  @Get('owner')
  owner() {
    return { ok: true }
  }

  @UseGuards(SSOJetAuthGuard)
  @Get('token')
  async token(@Req() req: unknown, @Res({ passthrough: true }) res: unknown) {
    const token = await this.ssojet.getAccessToken(req, res)
    return { length: token.length, refreshed: token.includes('refreshed') }
  }

  @Public()
  @UseGuards(SSOJetAuthGuard)
  @Get('maybe')
  maybe(@CurrentUser() user: { sub: string } | null) {
    return { signedIn: user !== null }
  }
}

@Controller('global')
class GlobalController {
  @Get('private')
  privateRoute(@CurrentUser('sub') sub: string) {
    return { sub }
  }

  @Public()
  @Get('public')
  publicRoute() {
    return { ok: true }
  }
}

@Controller('orgs')
class OrgController {
  constructor(@Inject(SSOJetManagement) private readonly management: SSOJetManagement) {}

  @UseGuards(SSOJetTenantAdminGuard)
  @Get(':tenantId/members')
  async members(@Param('tenantId') tenantId: string) {
    return (await this.management.listMembers(tenantId)).map((m) => m.email)
  }
}

export type Adapter = 'express' | 'fastify'

export async function createApp(
  adapter: Adapter,
  options: SSOJetModuleOptions = {},
  setup?: (app: INestApplication) => void,
): Promise<INestApplication> {
  @Module({
    imports: [SSOJetModule.forRoot({ ...baseOptions, ...options })],
    controllers: [TestController, GlobalController, OrgController],
  })
  class AppModule {}

  const app =
    adapter === 'fastify'
      ? await NestFactory.create(AppModule, new FastifyAdapter(), { logger: false })
      : await NestFactory.create(AppModule, { logger: false })
  setup?.(app)
  await app.init()
  if (adapter === 'fastify') {
    await (app.getHttpAdapter().getInstance() as { ready(): Promise<void> }).ready()
  }
  return app
}

/** A tiny browser: remembers cookies, never follows redirects. */
export class Browser {
  cookies = new Map<string, string>()
  constructor(private readonly app: INestApplication) {}

  private header(): string {
    return [...this.cookies].map(([k, v]) => `${k}=${v}`).join('; ')
  }

  async get(path: string, headers: Record<string, string> = {}) {
    const res = await request(this.app.getHttpServer())
      .get(path)
      .set({ cookie: this.header(), ...headers })
    this.store(res.headers['set-cookie'] as unknown as string[] | string | undefined)
    return res
  }

  store(setCookie: string[] | string | undefined): void {
    for (const line of [setCookie ?? []].flat()) {
      const [pair] = line.split(';')
      const eq = (pair ?? '').indexOf('=')
      const name = (pair ?? '').slice(0, eq)
      const value = (pair ?? '').slice(eq + 1)
      if (/Max-Age=0/i.test(line) || value === '') this.cookies.delete(name)
      else this.cookies.set(name, value)
    }
  }

  /** The full SSO round trip, as a browser and SSOJet would do it. */
  async login(idp: MockIdp, returnTo = '/dashboard') {
    const start = await this.get(`/auth/login?returnTo=${encodeURIComponent(returnTo)}`)
    const authorize = start.headers.location as string
    const state = new URL(authorize).searchParams.get('state') as string
    const cb = await this.get(
      `/auth/callback?code=${idp.codeFor(authorize)}&state=${encodeURIComponent(state)}`,
    )
    return { start, authorize, callback: cb }
  }
}
