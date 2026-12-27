/**
 * The files `node strut install:oauth-server` writes into an app: `config/oauth-server.ts` and
 * the migration for the server's tables. The app owns them afterwards (the Laravel way).
 *
 * The migration's file name carries a fixed timestamp, so installing twice (or in any order with
 * other packages) never creates a second copy: the installer only writes it when it is missing.
 *
 * @module
 */

/** Where the installer writes the config file, relative to the app root. */
export const CONFIG_PATH = 'config/oauth-server.ts'

/** The migration's file name (without folder). */
export const MIGRATION_FILE_NAME = '2026_12_27_000100_create_oauth_server_tables.ts'

/** Where the installer writes the migration, relative to the app root. */
export const MIGRATION_PATH: string = `database/migrations/${MIGRATION_FILE_NAME}`

/** The package's tables, in creation order. */
export const TABLES = [
  'oauth_clients',
  'oauth_auth_codes',
  'oauth_access_tokens',
  'oauth_refresh_tokens',
  'oauth_consents',
  'oauth_keys',
] as const

/**
 * The config file's source: plain data read from `.env`, so it can be cached with
 * `node strut config:cache`. No key material: signing keys live in the database.
 *
 * @example
 * await fs.write(CONFIG_PATH, CONFIG_SOURCE)
 */
export const CONFIG_SOURCE: string = `// OAuth server (@strutvane/oauth-server): this app becomes an OAuth 2.1 / OpenID Connect provider
// for other apps (the Laravel Passport equivalent).
//
// Register clients with: node strut oauth:client:create --name="My app" --redirect=https://app.example.com/callback
// Make the first signing key with: node strut oauth:keys:rotate
// Signing keys are stored in the database, encrypted with APP_KEY: never put key material here or in .env.
import { defineConfig } from '@strutvane/framework'

export default defineConfig((env) => ({
  enabled: env.boolean('OAUTH_SERVER_ENABLED', true),
  /** The issuer (an https origin). Empty: APP_URL. Clients pin it, so choose it once. */
  issuer: env.string('OAUTH_SERVER_ISSUER', ''),
  /** Where the endpoints live: /oauth/authorize, /oauth/token, /oauth/revoke… */
  path: '/oauth',
  /** Where a signed-out user goes from /oauth/authorize (a path on this app, never a full URL). */
  loginUrl: env.string('OAUTH_SERVER_LOGIN_URL', '/login'),
  /** The query parameter your login page reads to send the user back (?redirect=/oauth/authorize?…). */
  loginRedirectParam: 'redirect',
  /** Lifetimes, in seconds. */
  ttl: {
    accessToken: env.integer('OAUTH_SERVER_ACCESS_TOKEN_TTL', 3600),
    /** Every use rotates the refresh token; reusing an old one revokes the whole sign-in. */
    refreshToken: env.integer('OAUTH_SERVER_REFRESH_TOKEN_TTL', 2592000),
    authCode: 60,
    idToken: 3600,
    authorizeForm: 600,
  },
  /** ID-token signing algorithm for new keys: RS256 (default, accepted everywhere), PS256 or ES256. */
  algorithm: 'RS256',
  /**
   * Your API's scopes: name → what it lets a client do (shown on the consent screen). openid,
   * profile, email and offline_access are built in. For example:
   * 'orders:read': 'See your orders',
   */
  scopes: {},
  /** Scopes granted when a client names none. */
  defaultScopes: [],
  /** Remember a user's approval per client, so the next sign-in doesn't ask again. */
  rememberConsent: true,
  /** Requests per minute: per client (token, revoke, introspect) or per user (authorize, userinfo). */
  rateLimits: { token: 60, authorize: 30, revoke: 60, introspect: 300, userinfo: 120 },
}))
`

/**
 * The migration's source. Every table is `{ global: true }`: the authorization server is a
 * platform service, and the token endpoint must find a client before any tenant is known, so the
 * tenant a user approved a client in travels as data (`tenant_ref`, empty when none) into the
 * tokens and out through introspection. Times are epoch milliseconds (`*_ms`).
 *
 * @example
 * await fs.write(MIGRATION_PATH, migrationSource())
 */
export function migrationSource(): string {
  return `import { migration } from '@strutvane/framework/schema'

// OAuth server (@strutvane/oauth-server). Secrets are never stored: tokens, codes and client
// secrets are kept as SHA-256 hashes (*_hash), and private signing keys are encrypted with APP_KEY.
// { global: true }: platform tables (the tenant a grant was made in is the tenant_ref column).
// { internal: true }: no API resource and no admin screen of their own.
export default migration({
  up(schema) {
    schema.create(
      'oauth_clients',
      (t) => {
        t.id()
        t.string('client_id', 64)
        t.string('name', 120)
        t.string('secret_hash', 64).nullable()
        t.text('redirect_uris')
        t.text('grant_types')
        t.text('scopes')
        t.boolean('first_party')
        t.boolean('can_introspect')
        t.bigInteger('created_ms')
        t.bigInteger('revoked_ms').nullable()
        t.unique(['client_id'])
      },
      { global: true, internal: true },
    )
    schema.create(
      'oauth_auth_codes',
      (t) => {
        t.id()
        t.string('code_hash', 64)
        t.string('client_id', 64)
        t.string('user_id', 128)
        t.string('tenant_ref', 64)
        t.text('redirect_uri')
        t.text('scopes')
        t.string('code_challenge', 64)
        t.string('nonce', 255).nullable()
        t.string('family_id', 64)
        t.bigInteger('created_ms')
        t.bigInteger('expires_ms')
        t.bigInteger('used_ms').nullable()
        t.unique(['code_hash'])
        t.index(['expires_ms'])
      },
      { global: true, internal: true },
    )
    schema.create(
      'oauth_access_tokens',
      (t) => {
        t.id()
        t.string('token_hash', 64)
        t.string('family_id', 64).nullable()
        t.string('client_id', 64)
        t.string('user_id', 128).nullable()
        t.string('tenant_ref', 64)
        t.text('scopes')
        t.bigInteger('created_ms')
        t.bigInteger('expires_ms')
        t.bigInteger('revoked_ms').nullable()
        t.unique(['token_hash'])
        t.index(['family_id'])
        t.index(['user_id'])
        t.index(['expires_ms'])
      },
      { global: true, internal: true },
    )
    schema.create(
      'oauth_refresh_tokens',
      (t) => {
        t.id()
        t.string('token_hash', 64)
        t.string('family_id', 64)
        t.string('client_id', 64)
        t.string('user_id', 128)
        t.string('tenant_ref', 64)
        t.text('scopes')
        t.bigInteger('created_ms')
        t.bigInteger('expires_ms')
        t.bigInteger('rotated_ms').nullable()
        t.bigInteger('revoked_ms').nullable()
        t.unique(['token_hash'])
        t.index(['family_id'])
        t.index(['user_id'])
        t.index(['expires_ms'])
      },
      { global: true, internal: true },
    )
    schema.create(
      'oauth_consents',
      (t) => {
        t.id()
        t.string('user_id', 128)
        t.string('client_id', 64)
        t.string('tenant_ref', 64)
        t.text('scopes')
        t.bigInteger('updated_ms')
        t.unique(['user_id', 'client_id', 'tenant_ref'])
      },
      { global: true, internal: true },
    )
    schema.create(
      'oauth_keys',
      (t) => {
        t.id()
        t.string('kid', 64)
        t.string('alg', 16)
        t.text('public_jwk')
        t.text('private_jwk')
        t.string('status', 16)
        t.bigInteger('created_ms')
        t.bigInteger('retired_ms').nullable()
        t.unique(['kid'])
      },
      { global: true, internal: true },
    )
  },
  down(schema) {
    schema.dropIfExists('oauth_keys')
    schema.dropIfExists('oauth_consents')
    schema.dropIfExists('oauth_refresh_tokens')
    schema.dropIfExists('oauth_access_tokens')
    schema.dropIfExists('oauth_auth_codes')
    schema.dropIfExists('oauth_clients')
  },
})
`
}
