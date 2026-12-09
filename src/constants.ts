/** Injection token for the options passed to SSOJetModule.forRoot / forRootAsync. */
export const SSOJET_MODULE_OPTIONS = Symbol('SSOJET_MODULE_OPTIONS')
/** Injection token for the configured SSOJetClient from @ssojet/server-js. */
export const SSOJET_CLIENT = Symbol('SSOJET_CLIENT')

export const IS_PUBLIC_KEY = 'ssojet:public'
export const CLAIM_RULES_KEY = 'ssojet:claims'

export const LOGIN_PATH = '/auth/login'
/** Fixed by @ssojet/server-js: the redirect URI is APP_BASE_URL + this path. */
export const CALLBACK_PATH = '/auth/callback'
export const LOGOUT_PATH = '/auth/logout'
export const SESSION_PATH = '/auth/session'
export const AUTH_PATHS = [LOGIN_PATH, CALLBACK_PATH, LOGOUT_PATH, SESSION_PATH] as const
