/**
 * `OAuthServerServiceProvider`: wires the OAuth server into an app (RFC-0031 milestone A).
 *
 * - **register:** reads and validates `config/oauth-server.ts`, adds the `oauth:*` commands
 *   (always, so keys and clients can be managed with the endpoints switched off) and, when
 *   enabled, the schedule (purge hourly, key rotation when due daily).
 * - **boot:** fails closed on a bad setup (the issuer must be an https `APP_URL` origin outside
 *   local; the scope map must not reach protected resources), builds the services, binds
 *   `OAuthServerToken` and, when enabled, registers the `oauth.endpoints` hook.
 * - **`oauth.bearer` stays off** until the framework enforces `Actor.ceiling` (`seams.ts`); boot
 *   says so once.
 * - A missing signing key does not stop the boot (the command that makes one needs the app to
 *   boot): the token endpoint answers `oauth_signing_key_missing` until `oauth:keys:rotate` runs,
 *   and boot warns.
 *
 * Connections used (docs/17): container tokens (`KeyringToken`, `EncrypterToken`,
 * `DatabaseConnectionToken`, `RateLimitStoreToken`, `HooksToken`, `LoggerToken`, `ClockToken`,
 * `EventBusToken`, `ResourceCatalogToken`), the `http.onRequest` hook and domain events.
 *
 * @module
 */
import {
  type Application,
  DatabaseConnectionToken,
  EncrypterToken,
  KeyringToken,
  RateLimitStoreToken,
  ServiceProvider,
} from '@strutvane/framework'
import type { Logger } from '@strutvane/framework/contracts'
import {
  ClockToken,
  EventBusToken,
  HooksToken,
  LoggerToken,
  ResourceCatalogToken,
} from '@strutvane/framework/core'
import { HTTP_HOOKS, type HttpRequestHookPayload } from '@strutvane/framework/http'
import { ClientAdmin } from './client-admin.ts'
import { oauthCommands } from './commands.ts'
import { Db, type DbConnection } from './db.ts'
import { Digests } from './digest.ts'
import { errorFields } from './errors.ts'
import { createAudit, type OAuthBus } from './events.ts'
import { createEndpoints } from './http/endpoints.ts'
import { KeyAdmin } from './keys/key-admin.ts'
import { ACCESS_TOKEN_ALG, KeyRing } from './keys/key-ring.ts'
import { KeyStore, signingKeyAt } from './keys/key-store.ts'
import { encrypterSealer } from './keys/sealer.ts'
import { createLimiter } from './limiter.ts'
import { OAUTH_MESSAGES_EN } from './messages.ts'
import { checkScopeMap, PROTECTED_RESOURCES } from './scopes.ts'
import { frameworkEnforcesCeiling } from './seams.ts'
import { CONFIG_KEY, issuerFrom, type OAuthServerSettings, resolveSettings } from './settings.ts'
import { ClientStore } from './store/clients.ts'
import { GrantStore } from './store/grants.ts'
import { TokenService } from './token-service.ts'
import { type OAuthServer, OAuthServerToken, toVerifiedAccessToken } from './tokens.ts'

export { OAuthServerToken } from './tokens.ts'

/** The longest access-token lifetime the settings allow: keys stay published this long after retiring. */
const MAX_TOKEN_LIFETIME_MS = 3_600_000

/**
 * The provider (see the module docs).
 *
 * @example
 * // strutvane.config.ts (the installer adds it)
 * import { OAuthServerServiceProvider } from '@strutvane/oauth-server/provider'
 */
export class OAuthServerServiceProvider extends ServiceProvider {
  #settings: OAuthServerSettings | undefined

  /** The validated settings (after `register`). */
  get settings(): OAuthServerSettings | undefined {
    return this.#settings
  }

  override register(app: Application): void {
    const repository = app.configRepository
    const settings = resolveSettings(
      repository.has(CONFIG_KEY) ? repository.get(CONFIG_KEY) : undefined,
    )
    this.#settings = settings
    for (const command of oauthCommands(
      () => app.make(OAuthServerToken),
      (work) => app.run(work),
    ))
      app.addCommand(command)
    if (!settings.enabled) return
    app.addSchedule((schedule) => {
      schedule.command('oauth:purge').hourly()
      schedule.command('oauth:keys:rotate', ['--if-due']).daily()
    })
  }

  override boot(app: Application): void {
    const settings = this.#settings ?? resolveSettings(undefined)
    const container = app.container
    const logger = container.make(LoggerToken).child({ module: 'oauth-server' })
    const appUrl = app.configRepository.string('app.url', '')
    // Fail closed when serving; with the endpoints off only the commands run, which need no issuer.
    const issuer = settings.enabled
      ? issuerFrom(appUrl, app.environment)
      : safeIssuer(appUrl, app.environment)
    checkScopeMap(settings.scopes, PROTECTED_RESOURCES)
    warnUndeclaredResources(app, settings, logger)
    const clock = container.make(ClockToken)
    const now = (): number => clock.now()
    const db = new Db(() => app.make(DatabaseConnectionToken) as unknown as DbConnection)
    const clients = new ClientStore(db)
    const grants = new GrantStore(db)
    const keyStore = new KeyStore(db)
    const sealer = encrypterSealer(() => app.make(EncrypterToken))
    const ring = new KeyRing({
      alg: ACCESS_TOKEN_ALG,
      store: keyStore,
      sealer,
      log: logger,
      maxLifetimeMs: MAX_TOKEN_LIFETIME_MS,
    })
    const digests = new Digests(container.make(KeyringToken))
    const audit = createAudit(
      () =>
        container.has(EventBusToken) ? (app.make(EventBusToken) as unknown as OAuthBus) : undefined,
      logger,
    )
    const tenancy = tenancyOn(app)
    const tokens = new TokenService({
      settings,
      issuer,
      audience: settings.audience ?? issuer,
      ring,
      clients,
      grants,
      audit,
      tenancy,
      now,
    })
    const keys = new KeyAdmin({
      store: keyStore,
      ring,
      sealer,
      audit,
      now,
      rotationDays: settings.keys.rotationDays,
      prepublishHours: settings.keys.prepublishHours,
      maxLifetimeMs: MAX_TOKEN_LIFETIME_MS,
    })
    const admin = new ClientAdmin({
      settings,
      clients,
      grants,
      digests,
      audit,
      now,
      tenancy,
      onRevoked: () => tokens.forgetChecks(),
    })
    const server: OAuthServer = {
      async verifyAccessToken(token) {
        const verified = await tokens.verify(token)
        return verified === null ? null : toVerifiedAccessToken(verified)
      },
      async purge(afterMs) {
        const at = now()
        const removed = await grants.purge(at, at - afterMs)
        const secrets = await clients.purgeSecrets(at - afterMs)
        return { ...removed, secrets, keys: await keys.purge() }
      },
      tokens,
      clients: admin,
      keys,
    }
    container.value(OAuthServerToken, server)
    if (!settings.enabled) return
    const catalog = { ...OAUTH_MESSAGES_EN, ...settings.messages }
    const endpoints = createEndpoints({
      settings,
      issuer,
      tokens: () => tokens,
      clients: () => clients,
      digests: () => digests,
      ring: () => ring,
      limiter: () => createLimiter(() => app.make(RateLimitStoreToken), settings.rateLimits),
      audit: () => audit,
      logger: () => logger,
      catalog,
      now,
    })
    // HooksToken is typed for every hook (payload `unknown`); the framework passes this hook an
    // HttpRequestHookPayload.
    container
      .make(HooksToken)
      .on(
        HTTP_HOOKS.request,
        (payload, control) => endpoints(payload as HttpRequestHookPayload, control),
        {
          name: 'oauth.endpoints',
          before: 'auth.identity',
        },
      )
    if (!frameworkEnforcesCeiling())
      logger.info('oauth-server: OAuth tokens are not accepted on app routes yet', {
        hint: 'This framework release does not enforce token scopes on actors, so the oauth.bearer hook stays off. Check tokens in your API with app.make(OAuthServerToken).verifyAccessToken(jwt) and enforce the scopes it returns.',
      })
    void ring
      .verifyKeys(now())
      .then((loaded) => {
        if (signingKeyAt(loaded, now()) === undefined)
          logger.warn(
            'oauth-server: there is no signing key, so the token endpoint cannot issue tokens',
            {
              hint: 'Run node strut migrate, then node strut oauth:keys:rotate.',
            },
          )
      })
      .catch((error: unknown) => {
        logger.warn('oauth-server: the signing keys could not be read at boot', {
          ...errorFields(error),
          hint: 'Run node strut migrate, then node strut oauth:keys:rotate.',
        })
      })
  }
}

/** The issuer when the endpoints are off: never thrown on, never served. */
function safeIssuer(appUrl: string, environment: string): string {
  try {
    return issuerFrom(appUrl, environment)
  } catch {
    return 'http://localhost'
  }
}

function tenancyOn(app: Application): boolean {
  const repository = app.configRepository
  const tenancy: unknown = repository.has('tenancy') ? repository.get('tenancy') : undefined
  return (tenancy as { readonly enabled?: unknown } | undefined)?.enabled === true
}

/** RFC-0031 §11.2: a permission no resource declares only warns (no permission catalog exists). */
function warnUndeclaredResources(
  app: Application,
  settings: OAuthServerSettings,
  logger: Logger,
): void {
  if (!app.container.has(ResourceCatalogToken)) return
  const catalog = app.make(ResourceCatalogToken)
  const unknown = new Set<string>()
  for (const scope of Object.values(settings.scopes))
    for (const permission of scope.permissions) {
      const resource = permission.slice(0, permission.indexOf('.'))
      if (catalog.describe(resource) === undefined) unknown.add(resource)
    }
  if (unknown.size > 0)
    logger.warn('oauth-server: scopes name resources no model declares', {
      resources: [...unknown].sort().join(', '),
      hint: 'Check the permissions in config/oauth-server.ts; a custom route permission is fine.',
    })
}
