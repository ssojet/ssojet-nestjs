import { Module } from '@nestjs/common'
import { NestFactory } from '@nestjs/core'
import { ConfigError } from '@ssojet/server-js'
import { describe, expect, it } from 'vitest'
import { resolveConfigInput } from '../src/config.js'
import { SSOJetModule, SSOJetService } from '../src/index.js'

const env = {
  SSOJET_DOMAIN: 'acme.auth.ssojet.com',
  SSOJET_CLIENT_ID: 'id',
  SSOJET_CLIENT_SECRET: 'secret',
  APP_BASE_URL: 'https://app.example.com',
  SSOJET_SESSION_ENCRYPTION_KEY: `${'k'.repeat(16)}abcdefghijklmnopqrstuvwxyz`,
}

describe('configuration', () => {
  it('reads everything from the environment', () => {
    const c = resolveConfigInput({}, env)
    expect(c).toMatchObject({
      domain: env.SSOJET_DOMAIN,
      clientId: 'id',
      appBaseUrl: env.APP_BASE_URL,
    })
  })

  it('explicit options win over the environment', () => {
    expect(resolveConfigInput({ clientId: 'explicit' }, env).clientId).toBe('explicit')
  })

  it('names every missing variable', () => {
    expect(() => resolveConfigInput({}, { SSOJET_DOMAIN: 'x' })).toThrow(
      /SSOJET_CLIENT_ID, SSOJET_CLIENT_SECRET, APP_BASE_URL, SSOJET_SESSION_ENCRYPTION_KEY/,
    )
  })

  it('a misconfigured app fails to start', async () => {
    @Module({ imports: [SSOJetModule.forRoot({ env: {} })] })
    class Broken {}
    await expect(
      NestFactory.create(Broken, { logger: false, abortOnError: false }),
    ).rejects.toThrow(ConfigError)
  })

  it('a weak session key fails to start', async () => {
    @Module({
      imports: [SSOJetModule.forRoot({ env: { ...env, SSOJET_SESSION_ENCRYPTION_KEY: 'short' } })],
    })
    class Weak {}
    await expect(NestFactory.create(Weak, { logger: false, abortOnError: false })).rejects.toThrow(
      /at least 32/,
    )
  })

  it('forRootAsync builds from an injected config source', async () => {
    const CONFIG = Symbol('CONFIG')
    @Module({ providers: [{ provide: CONFIG, useValue: env }], exports: [CONFIG] })
    class ConfigModule {}

    @Module({
      imports: [
        SSOJetModule.forRootAsync({
          imports: [ConfigModule],
          inject: [CONFIG],
          useFactory: async (cfg: typeof env) => ({ env: cfg }),
        }),
      ],
    })
    class AsyncApp {}

    const app = await NestFactory.create(AsyncApp, { logger: false })
    expect(app.get(SSOJetService).client.config.domain).toBe(env.SSOJET_DOMAIN)
    expect(app.get(SSOJetService).secureCookies).toBe(true)
    await app.close()
  })
})
