import { createParamDecorator, type ExecutionContext, SetMetadata } from '@nestjs/common'
import type { UserClaims } from '@ssojet/server-js'
import { CLAIM_RULES_KEY, IS_PUBLIC_KEY } from './constants.js'
import { rawRequest } from './http.js'
import { resolvedByRequest } from './state.js'
import type { ClaimRule } from './types.js'

/** Lets signed-out users through SSOJetAuthGuard (for example under `globalGuard`). */
export const Public = () => SetMetadata(IS_PUBLIC_KEY, true)

/** Requires the signed-in user's `claim` to equal `value`, else 403. */
export const ClaimEquals = (claim: string, value: unknown) =>
  SetMetadata(CLAIM_RULES_KEY, [{ kind: 'equals', claim, value } satisfies ClaimRule])

/**
 * Requires the user's `claim` (an array, or a space-separated string such as
 * `scope`) to contain every value, else 403.
 */
export const ClaimIncludes = (claim: string, ...values: unknown[]) =>
  SetMetadata(CLAIM_RULES_KEY, [{ kind: 'includes', claim, values } satisfies ClaimRule])

/**
 * The signed-in user's verified claims, or `null`. Requires SSOJetAuthGuard on
 * the route (or globally). Pass a claim name for one value: `@CurrentUser('email')`.
 */
export const CurrentUser = createParamDecorator(
  (claim: string | undefined, ctx: ExecutionContext): UserClaims | unknown | null => {
    const state = resolvedByRequest.get(rawRequest(ctx.switchToHttp().getRequest()))
    if (!state) {
      throw new Error('@CurrentUser() needs SSOJetAuthGuard on this route or registered globally')
    }
    if (!state.user) return null
    return claim ? (state.user[claim] ?? null) : state.user
  },
)
