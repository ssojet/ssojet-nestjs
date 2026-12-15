import {
  BadRequestException,
  type CanActivate,
  type ExecutionContext,
  ForbiddenException,
  Inject,
  Injectable,
  ServiceUnavailableException,
  UnauthorizedException,
} from '@nestjs/common'
import { ManagementApiError, SSOJetManagement } from '@ssojet/server-js'
import { SSOJetService } from './ssojet.service.js'

const ID = /^[0-9a-f]{24}$/

/**
 * Allows the request only when the signed-in user is an owner or admin of
 * the organization named by the `:tenantId` route parameter, checked live
 * with the Management API (never from token claims, which are a snapshot).
 * 401 when signed out, 400 for a malformed ID, 403 otherwise.
 *
 * ```ts
 * @UseGuards(SSOJetTenantAdminGuard)
 * @Post('tenants/:tenantId/invitations')
 * ```
 */
@Injectable()
export class SSOJetTenantAdminGuard implements CanActivate {
  constructor(
    @Inject(SSOJetService) private readonly ssojet: SSOJetService,
    @Inject(SSOJetManagement) private readonly management: SSOJetManagement,
  ) {}

  async canActivate(context: ExecutionContext): Promise<boolean> {
    if (context.getType() !== 'http') return false
    const req = context.switchToHttp().getRequest<{ params?: Record<string, string> }>()
    const state = await this.ssojet.getAuthState(req)
    if (!state.isAuthenticated || !state.user)
      throw new UnauthorizedException({ error: 'unauthorized' })

    const tenantId = req.params?.tenantId
    if (!tenantId || !ID.test(tenantId))
      throw new BadRequestException({ error: 'invalid_tenant_id' })

    // Users of other identity providers have no SSOJet ID and manage nothing here.
    if (!ID.test(state.user.sub)) throw new ForbiddenException({ error: 'forbidden' })

    let admin: boolean
    try {
      admin = await this.management.isTenantAdmin(tenantId, state.user.sub)
    } catch (err) {
      // A tenant SSOJet does not know is a 400 there; to this user it is simply not theirs.
      if (err instanceof ManagementApiError && err.status === 400) admin = false
      else throw new ServiceUnavailableException({ error: 'management_api_unavailable' })
    }
    if (!admin) throw new ForbiddenException({ error: 'forbidden' })
    return true
  }
}
