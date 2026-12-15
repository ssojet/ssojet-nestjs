import {
  type DynamicModule,
  Inject,
  Logger,
  type MiddlewareConsumer,
  Module,
  type NestModule,
  type OnApplicationBootstrap,
  Optional,
  type Provider,
  RequestMethod,
} from '@nestjs/common'
import { APP_GUARD, ApplicationConfig } from '@nestjs/core'
import { SSOJetClient, SSOJetManagement } from '@ssojet/server-js'
import { resolveConfigInput } from './config.js'
import { AUTH_PATHS, CALLBACK_PATH, SSOJET_CLIENT, SSOJET_MODULE_OPTIONS } from './constants.js'
import { managementProvider } from './management.js'
import { SSOJetRoutesMiddleware } from './routes.middleware.js'
import { SSOJetAuthGuard } from './ssojet.guard.js'
import { SSOJetService } from './ssojet.service.js'
import { SSOJetTenantAdminGuard } from './tenant-admin.guard.js'
import type { SSOJetModuleAsyncOptions, SSOJetModuleOptions } from './types.js'

const clientProvider: Provider = {
  provide: SSOJET_CLIENT,
  inject: [SSOJET_MODULE_OPTIONS],
  // Validates configuration at startup: a misconfigured app fails to boot.
  useFactory: (options: SSOJetModuleOptions) =>
    new SSOJetClient(resolveConfigInput(options, options.env ?? process.env)),
}

function providers(globalGuard: boolean | undefined): Provider[] {
  const list: Provider[] = [
    clientProvider,
    managementProvider,
    SSOJetService,
    SSOJetAuthGuard,
    SSOJetTenantAdminGuard,
    SSOJetRoutesMiddleware,
  ]
  if (globalGuard) list.push({ provide: APP_GUARD, useExisting: SSOJetAuthGuard })
  return list
}

const exported = [
  SSOJetService,
  SSOJetAuthGuard,
  SSOJetTenantAdminGuard,
  SSOJetManagement,
  SSOJET_CLIENT,
]

@Module({})
export class SSOJetModule implements NestModule, OnApplicationBootstrap {
  private readonly logger = new Logger('SSOJetModule')

  constructor(
    @Optional() @Inject(ApplicationConfig) private readonly appConfig?: ApplicationConfig,
  ) {}

  static forRoot(options: SSOJetModuleOptions = {}): DynamicModule {
    return {
      module: SSOJetModule,
      global: true,
      providers: [
        { provide: SSOJET_MODULE_OPTIONS, useValue: options },
        ...providers(options.globalGuard),
      ],
      exports: exported,
    }
  }

  static forRootAsync(options: SSOJetModuleAsyncOptions): DynamicModule {
    return {
      module: SSOJetModule,
      global: true,
      imports: options.imports ?? [],
      providers: [
        {
          provide: SSOJET_MODULE_OPTIONS,
          useFactory: options.useFactory,
          inject: options.inject ?? [],
        },
        ...providers(options.globalGuard),
      ],
      exports: exported,
    }
  }

  configure(consumer: MiddlewareConsumer): void {
    consumer
      .apply(SSOJetRoutesMiddleware)
      .forRoutes(...AUTH_PATHS.map((path) => ({ path, method: RequestMethod.ALL })))
  }

  /**
   * The redirect URI is APP_BASE_URL + /auth/callback, so a global prefix
   * must not apply to the auth routes. Warn when it would.
   */
  onApplicationBootstrap(): void {
    try {
      const prefix = this.appConfig?.getGlobalPrefix()
      if (!prefix) return
      const excludes = this.appConfig?.getGlobalPrefixOptions()?.exclude ?? []
      const excluded = excludes.some((e) => {
        const r = (e as { pathRegex?: RegExp }).pathRegex
        return r ? r.test(CALLBACK_PATH) || r.test(CALLBACK_PATH.slice(1)) : false
      })
      if (!excluded) {
        this.logger.warn(
          `Global prefix "${prefix}" also applies to the SSOJet routes, so ${CALLBACK_PATH} will not be found. ` +
            `Exclude them: app.setGlobalPrefix('${prefix}', { exclude: ['auth/login', 'auth/callback', 'auth/logout', 'auth/session'] })`,
        )
      }
    } catch {
      /* diagnostics only */
    }
  }
}
