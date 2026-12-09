import type { IncomingMessage } from 'node:http'
import type { SSOJetAuthState } from './types.js'

/**
 * Per-request auth state, keyed by the Node request so the guard, the
 * service and the param decorators share one decryption per request on
 * both Express and Fastify. A WeakMap keeps it off the request object.
 */
export const stateByRequest = new WeakMap<IncomingMessage, Promise<SSOJetAuthState>>()
export const resolvedByRequest = new WeakMap<IncomingMessage, SSOJetAuthState>()

export const SIGNED_OUT: SSOJetAuthState = Object.freeze({
  isAuthenticated: false,
  user: null,
  session: null,
}) as SSOJetAuthState
