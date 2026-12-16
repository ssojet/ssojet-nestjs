# @ssojet/nestjs

Official [SSOJet](https://ssojet.com) module for [NestJS](https://nestjs.com). Add enterprise SSO (SAML and OIDC through your customers' identity providers) to a NestJS app: login routes, encrypted sessions, a guard, and decorators.

- Works with **NestJS 10, 11 and 12**, on **Express** and **Fastify**
- Sessions live in an encrypted, `httpOnly` cookie. No database, no token in the browser
- Authorization Code flow with PKCE, `state` and `nonce`, ID tokens verified against SSOJet's keys
- `GET /auth/session` for browser apps such as [`@ssojet/react`](https://github.com/ssojet/ssojet-react)

## Install

```bash
npm install @ssojet/nestjs
```

## Configure

In the SSOJet dashboard, add the redirect URI `APP_BASE_URL` + `/auth/callback` to your application (for example `http://localhost:3000/auth/callback`). Then set:

```bash
SSOJET_DOMAIN=your-project.auth.ssojet.com
SSOJET_CLIENT_ID=your-client-id
SSOJET_CLIENT_SECRET=your-client-secret
APP_BASE_URL=http://localhost:3000
# 32+ random characters: node -e "console.log(require('crypto').randomBytes(32).toString('base64url'))"
SSOJET_SESSION_ENCRYPTION_KEY=
```

A missing or weak setting stops the app at startup, with the variable named.

## Quick start

```ts
// app.module.ts
import { Module } from '@nestjs/common'
import { SSOJetModule } from '@ssojet/nestjs'
import { ProfileController } from './profile.controller'

@Module({
  imports: [SSOJetModule.forRoot()],
  controllers: [ProfileController],
})
export class AppModule {}
```

```ts
// profile.controller.ts
import { Controller, Get, UseGuards } from '@nestjs/common'
import { CurrentUser, SSOJetAuthGuard, type UserClaims } from '@ssojet/nestjs'

@Controller('profile')
@UseGuards(SSOJetAuthGuard)
export class ProfileController {
  @Get()
  me(@CurrentUser() user: UserClaims) {
    return { id: user.sub, email: user.email }
  }
}
```

That's it. The module serves:

| Route | Does |
|---|---|
| `GET /auth/login` | Starts login. Optional `returnTo` (a path on your app), `connection_id`, `login_hint` |
| `GET /auth/callback` | Finishes login, sets the session cookie, returns to `returnTo` |
| `POST /auth/logout` | Ends the session. By default exactly as in earlier versions (`302`, `returnTo` from the query). With `logout: { allowGet: false }`: `303`, same-origin or trusted origins only, `returnTo` from a form field or the query. See [Logout](#logout) |
| `GET /auth/logout` | **Deprecated.** Ends the session, `302` redirect. Optional `returnTo`. On by default; turn off with `logout: { allowGet: false }` |
| `GET /auth/session` | `{ isAuthenticated, user, expiresAt }` for browser apps. Never a token |

### Send users to their company's identity provider

```
/auth/login?login_hint=ada@acme.com     routed by the email domain
/auth/login?connection_id=conn_123      straight to one connection
```

## Protecting routes

`SSOJetAuthGuard` lets signed-in users through. Otherwise:

- a browser page request (`GET` with `Accept: text/html`) is redirected to `/auth/login` and back;
- anything else gets `401`.

### Protect everything by default

```ts
SSOJetModule.forRoot({ globalGuard: true })
```

Then open individual routes with `@Public()`:

```ts
@Public()
@Get('health')
health() { return 'ok' }
```

On a `@Public()` route `@CurrentUser()` is still filled in when someone is signed in, and `null` otherwise.

### Require claims

```ts
@UseGuards(SSOJetAuthGuard)
@ClaimEquals('tenant_id', 'acme')        // claim must equal the value
@ClaimIncludes('roles', 'admin')         // array (or space-separated) claim must contain all values
@Get('admin')
admin() {}
```

A signed-in user who fails a rule gets `403`. Rules on the controller and on the method must all pass.

### The current user

```ts
me(@CurrentUser() user: UserClaims) {}         // all verified ID-token claims
me(@CurrentUser('email') email: string) {}     // one claim
```

## Calling your APIs with the access token

```ts
import { Req, Res } from '@nestjs/common'
import { SSOJetService } from '@ssojet/nestjs'

constructor(private readonly ssojet: SSOJetService) {}

@UseGuards(SSOJetAuthGuard)
@Get('orders')
async orders(@Req() req: Request, @Res({ passthrough: true }) res: Response) {
  const token = await this.ssojet.getAccessToken(req, res)
  // call your API with `Authorization: Bearer ${token}`
}
```

The token is refreshed when it is about to expire, and the session cookie is rewritten on `res`. If it can no longer be refreshed, `getAccessToken` throws `401`.

## Organizations, members and invitations

Set the credentials of a machine-to-machine application from the SSOJet dashboard:

```bash
SSOJET_MANAGEMENT_CLIENT_ID=
SSOJET_MANAGEMENT_CLIENT_SECRET=
```

Then inject `SSOJetManagement` (from `@ssojet/server-js`) and protect each route with `SSOJetTenantAdminGuard`. The guard lets a request through only when the signed-in user is an active owner or admin of the organization in the `:tenantId` route parameter. It checks this live with the Management API, never from token claims. It answers 401 when signed out, 400 for a malformed ID, 403 otherwise, and 503 if SSOJet cannot be reached; it never fails open.

```ts
import { Body, Controller, Get, Inject, Param, Post, UseGuards } from '@nestjs/common'
import { CurrentUser, SSOJetManagement, SSOJetTenantAdminGuard, type UserClaims } from '@ssojet/nestjs'

@Controller('api/orgs/:tenantId')
@UseGuards(SSOJetTenantAdminGuard)
export class TeamController {
  constructor(@Inject(SSOJetManagement) private readonly management: SSOJetManagement) {}

  @Get('members')
  members(@Param('tenantId') tenantId: string) {
    return this.management.listMembers(tenantId)
  }

  @Post('invitations')
  invite(@Param('tenantId') tenantId: string, @Body() body: { email: string; roleId: string }, @CurrentUser() user: UserClaims) {
    return this.management.inviteMember(tenantId, {
      invitee: { email: body.email },
      inviter: { email: String(user.email) },
      roleIds: [body.roleId],
    })
  }
}
```

The management token stays on the server. Do not return `invitationUrl` to the browser: it is the invitee's secret link. The full client is described in [`@ssojet/server-js`](https://github.com/ssojet/ssojet-server-js#management-api-organizations-members-and-invitations).

## Async configuration

```ts
import { ConfigModule, ConfigService } from '@nestjs/config'

SSOJetModule.forRootAsync({
  imports: [ConfigModule],
  inject: [ConfigService],
  useFactory: (config: ConfigService) => ({
    domain: config.getOrThrow('SSOJET_DOMAIN'),
    clientId: config.getOrThrow('SSOJET_CLIENT_ID'),
    clientSecret: config.getOrThrow('SSOJET_CLIENT_SECRET'),
    appBaseUrl: config.getOrThrow('APP_BASE_URL'),
    sessionSecrets: [config.getOrThrow('SSOJET_SESSION_ENCRYPTION_KEY')],
  }),
})
```

## Options

| Option | Env variable | Default |
|---|---|---|
| `domain` | `SSOJET_DOMAIN` | required |
| `clientId` | `SSOJET_CLIENT_ID` | required |
| `clientSecret` | `SSOJET_CLIENT_SECRET` | required |
| `appBaseUrl` | `APP_BASE_URL` | required |
| `sessionSecrets` | `SSOJET_SESSION_ENCRYPTION_KEY` | required. Several keys rotate: the first encrypts, all decrypt |
| `scope` | | `openid profile email offline_access` |
| `authorizationParams` | | added to every login |
| `sessionTtlSec` | | `86400` |
| `clockToleranceSec` | | `60` |
| `globalGuard` | | `false` |
| `env` | | `process.env` |
| `logout.allowGet` | | `true`. Serve `GET /auth/logout`; when `false` it answers `405` with `Allow: POST` |
| `logout.warnOnGet` | | `false`. Print a one-time deprecation warning when GET logout is used |
| `logout.trustedOrigins` | | `[]`. Extra origins (e.g. `https://app.example.com`) allowed to `POST /auth/logout` once `allowGet` is `false`. Exact origins only, https unless localhost; checked at startup |

## Logout

Log out with a POST form:

```html
<form method="post" action="/auth/logout">
  <input type="hidden" name="returnTo" value="/goodbye" />
  <button type="submit">Log out</button>
</form>
```

By default (`logout.allowGet` is `true`) `POST /auth/logout` behaves exactly as in earlier versions: it ends the session and answers `302`, reading `returnTo` from the query string, with no origin check. That costs nothing in security: while `GET /auth/logout` is open, any site can log users out with it anyway.

Once you set `logout: { allowGet: false }`, `POST /auth/logout` becomes the protected logout. It answers `303 See Other` with the same redirect, reads `returnTo` from the form field, else from the query string, through the same open-redirect check as login. No JSON or token is needed. On the Express platform Nest's own body parser reads the form; on Fastify the module reads it and refuses bodies over 4 KB with `413`.

**Cross-site request protection** (only with `allowGet: false`). The POST route accepts requests from your own origin and from `logout.trustedOrigins`, using standard origin verification (OWASP CSRF Prevention Cheat Sheet, "Fetch Metadata" and "Verifying Origin With Standard Headers"):

1. `Sec-Fetch-Site: same-origin` or `none` is accepted. Any other value (`same-site`, `cross-site`) is accepted only if `Origin` is one of `logout.trustedOrigins`.
2. Without it, `Origin` must equal the origin of `APP_BASE_URL` or a trusted origin.
3. With neither header, `Referer` must be on the origin of `APP_BASE_URL` or a trusted origin.
4. Otherwise the answer is `403` and the session is left alone.

Browsers set these headers and page scripts cannot forge them. Behind a proxy, `APP_BASE_URL` must be the public URL users see. A browser app on another origin can POST to logout once you list it (see [With a browser app](#with-a-browser-app)).

### GET logout is deprecated

`GET /auth/logout` still works exactly as before, so existing `<a href="/auth/logout">` links keep working. It is deprecated because any other site can log your users out with it (for example with an `<img>` tag). Set `logout: { warnOnGet: true }` to have the first GET logout in a process print one `console.warn` as a reminder to migrate. It is off by default, so your log output does not change.

```ts
SSOJetModule.forRoot({
  logout: {
    allowGet: false, // GET /auth/logout answers 405 with `Allow: POST`
    // warnOnGet: true, // or keep GET and print a one-time reminder
  },
})
```

**Migrating.** Replace logout links with the form above, then set `logout: { allowGet: false }`. The next major version will default `allowGet` to `false`. Until then a deprecated link keeps working:

```html
<!-- Deprecated: works while logout.allowGet is true (the default in 0.x). -->
<a href="/auth/logout">Log out</a>
```

Earlier versions answered any method on `/auth/logout`, and with the default options they still do, unchanged. With `allowGet: false`, `GET` and `HEAD` answer `405`, `POST` is origin-checked as above, and other methods behave as before.

## Global prefix

The redirect URI is always `APP_BASE_URL` + `/auth/callback`. If you use `setGlobalPrefix`, exclude the auth routes from it:

```ts
app.setGlobalPrefix('api', {
  exclude: ['auth/login', 'auth/callback', 'auth/logout', 'auth/session'],
})
```

The module logs a warning at startup if you forget.

## With a browser app

`/auth/session` is what [`@ssojet/react`](https://github.com/ssojet/ssojet-react) reads. Serve the browser app from the same origin (or proxy `/auth` to NestJS). If the browser app is on another origin, allow only that origin, with credentials:

```ts
app.enableCors({ origin: 'https://app.example.com', credentials: true })
```

Never use `origin: true` or `'*'` with credentials: any website could then read who is signed in.

To let that browser app log out with POST once GET logout is off, list its origin:

```ts
SSOJetModule.forRoot({
  logout: { allowGet: false, trustedOrigins: ['https://app.example.com'] },
})
```

Entries must be exact origins (`scheme://host[:port]`, no path or trailing slash), over https unless the host is `localhost`; a bad entry fails the app at startup.

## Security

- **Tokens never reach the browser.** Access, refresh and ID tokens are encrypted (AES-GCM) inside an `httpOnly`, `SameSite=Lax` cookie, `Secure` when `APP_BASE_URL` is https. Large sessions are split across several cookies.
- **Login CSRF and replay are refused.** The callback requires the `state` and the transaction cookie set at login; each authorization code works once.
- **Logout CSRF can be shut off.** Set `logout: { allowGet: false }`: the deprecated `GET /auth/logout` then answers `405`, and `POST /auth/logout` only accepts your own origin and `logout.trustedOrigins` (see [Logout](#logout)).
- **No open redirects.** `returnTo` must be a path on your app; anything else lands on `/`.
- **Identity-provider error text is never echoed** back to the browser.
- **A tampered, expired or other-key cookie** is treated as signed out.
- Outside HTTP (WebSockets, microservices) `SSOJetAuthGuard` refuses, since there is no cookie to check.

Found a vulnerability? Report it privately from this repository's **Security** tab ("Report a vulnerability") rather than opening an issue.

## Related

- [`@ssojet/server-js`](https://github.com/ssojet/ssojet-server-js): the framework-free core this module uses
- [`@ssojet/hono`](https://github.com/ssojet/ssojet-hono): the same for Hono
- [`@ssojet/react`](https://github.com/ssojet/ssojet-react): React hooks and components

## License

MIT
