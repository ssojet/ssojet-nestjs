import {
  type CanActivate,
  type ExecutionContext,
  ForbiddenException,
  HttpException,
  HttpStatus,
  Inject,
  Injectable,
  UnauthorizedException,
} from '@nestjs/common'
import { Reflector } from '@nestjs/core'
import { CLAIM_RULES_KEY, IS_PUBLIC_KEY, LOGIN_PATH } from './constants.js'
import { rawRequest, requestUrl, setHeader } from './http.js'
import { SSOJetService } from './ssojet.service.js'
import type { ClaimRule } from './types.js'

/**
 * Requires a signed-in user. A browser page request (GET, Accept: text/html)
 * is redirected to login and back; anything else gets 401 JSON. Claim rules
 * from @ClaimEquals / @ClaimIncludes on the class and the handler must all pass (else 403).
 */
@Injectable()
export class SSOJetAuthGuard implements CanActivate {
  constructor(
    @Inject(Reflector) private readonly reflector: Reflector,
    @Inject(SSOJetService) private readonly ssojet: SSOJetService,
  ) {}

  async canActivate(context: ExecutionContext): Promise<boolean> {
    // Fail closed outside HTTP (WebSocket, microservices): there is no cookie to check.
    if (context.getType() !== 'http') return false

    const targets = [context.getHandler(), context.getClass()]
    const isPublic = this.reflector.getAllAndOverride<boolean>(IS_PUBLIC_KEY, targets)
    const http = context.switchToHttp()
    const req = http.getRequest()
    const state = await this.ssojet.getAuthState(req)

    if (isPublic) return true
    if (!state.isAuthenticated || !state.user) {
      const raw = rawRequest(req)
      if (raw.method === 'GET' && (raw.headers.accept ?? '').includes('text/html')) {
        const url = requestUrl(raw)
        const returnTo = encodeURIComponent(url.pathname + url.search)
        setHeader(http.getResponse(), 'location', `${LOGIN_PATH}?returnTo=${returnTo}`)
        throw new HttpException({ error: 'unauthorized' }, HttpStatus.FOUND)
      }
      throw new UnauthorizedException({ error: 'unauthorized' })
    }

    const rules = [
      ...(this.reflector.get<ClaimRule[]>(CLAIM_RULES_KEY, context.getClass()) ?? []),
      ...(this.reflector.get<ClaimRule[]>(CLAIM_RULES_KEY, context.getHandler()) ?? []),
    ]
    for (const rule of rules) {
      if (!satisfies(state.user as Record<string, unknown>, rule)) {
        throw new ForbiddenException({ error: 'forbidden' })
      }
    }
    return true
  }
}

function satisfies(user: Record<string, unknown>, rule: ClaimRule): boolean {
  const actual = user[rule.claim]
  if (rule.kind === 'equals') return actual === rule.value
  const list = Array.isArray(actual) ? actual : typeof actual === 'string' ? actual.split(' ') : []
  return rule.values.every((v) => list.includes(v))
}
