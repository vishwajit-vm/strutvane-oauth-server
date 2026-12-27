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

/** The package's tables, in creation order (milestone A of RFC-0031). */
export const TABLES = [
  'oauth_clients',
  'oauth_client_secrets',
  'oauth_grants',
  'oauth_revoked_tokens',
  'oauth_signing_keys',
] as const

/**
 * The config file's source: plain data read from `.env`, so it can be cached with
 * `node strut config:cache`. No key material: signing keys live in the database.
 *
 * @example
 * await fs.write(CONFIG_PATH, CONFIG_SOURCE)
 */
export const CONFIG_SOURCE: string = `// OAuth server (@strutvane/oauth-server): this app becomes an OAuth 2.1 authorization server
// (the Laravel Passport equivalent). This release serves the client credentials grant, discovery,
// JWKS, revocation and introspection (RFC-0031 milestone A).
//
//   node strut migrate                      # creates the oauth_* tables
//   node strut oauth:keys:rotate            # makes the first signing key
//   node strut oauth:client:create "Billing sync" --grant client_credentials --scope invoices:read
//
// No secret lives here or in .env: client secrets are keyed digests and signing keys are sealed
// under APP_KEY, both in the database. The issuer is the APP_URL origin (https outside local).
import { defineConfig } from '@strutvane/framework'

export default defineConfig((env) => ({
  enabled: env.boolean('OAUTH_SERVER_ENABLED', true),
  /** The access tokens' aud claim. Empty: the APP_URL origin. */
  audience: env.string('OAUTH_SERVER_AUDIENCE', ''),
  /** Access-token lifetime in seconds (at most 3600). */
  ttl: { accessToken: env.integer('OAUTH_SERVER_ACCESS_TOKEN_TTL', 600) },
  /** Signing-key rotation: a new key is published prepublishHours before it signs anything. */
  keys: { rotationDays: env.integer('OAUTH_SERVER_KEY_ROTATION_DAYS', 90), prepublishHours: 24 },
  /**
   * Your API's scopes. A scope is a ceiling: a token may do at most what its scopes' permissions
   * allow, and never more than the client's roles allow. For example:
   *   'invoices:read': { permissions: ['invoice.viewAny', 'invoice.view'], description: 'Read your invoices' },
   * "*" is refused, and so are identity, role, tenancy and audit resources unless operatorOnly: true.
   */
  scopes: {},
  /** Requests per minute (per authenticated client; failures per address). */
  rateLimits: { token: 60, tokenFailures: 20, revoke: 60, introspect: 600 },
}))
`

/**
 * The migration's source (RFC-0031 §6). Every table is a **platform table** (`{ global: true }`,
 * §9): the token endpoint finds a client by `client_id` and a grant by its id before any tenant is
 * known, so tenants are recorded as bindings (`owner_tenant_id`, `bound_tenant_id`) and enforced
 * by the package's code, never by row-level security. `{ internal: true }`: no CRUD API and no
 * admin screen of their own. Times are epoch milliseconds.
 *
 * @example
 * await fs.write(MIGRATION_PATH, migrationSource())
 */
export function migrationSource(): string {
  return `import { migration } from '@strutvane/framework/schema'

// OAuth server (@strutvane/oauth-server), RFC-0031 milestone A. No secret is stored in the clear:
// client secrets are keyed digests (HMAC under APP_KEY), private signing keys are sealed under
// APP_KEY, and access tokens are not stored at all (their grant is checked instead).
// { global: true }: platform tables; tenants are bindings (owner_tenant_id, bound_tenant_id).
// { internal: true }: never served by the CRUD API. Times are epoch milliseconds.
export default migration({
  up(schema) {
    schema.create(
      'oauth_clients',
      (t) => {
        t.uuid('id').primary()
        t.string('client_id', 32)
        t.string('name', 120)
        t.string('type', 16)
        t.string('owner_tenant_id', 36).nullable()
        t.boolean('first_party')
        t.boolean('introspect')
        t.text('grant_types')
        t.text('scopes')
        t.text('roles')
        t.text('redirect_uris')
        t.string('created_by', 160).nullable()
        t.bigInteger('created_at')
        t.bigInteger('last_used_at').nullable()
        t.bigInteger('revoked_at').nullable()
        t.unique(['client_id'])
        t.index(['owner_tenant_id'])
      },
      { global: true, internal: true },
    )
    schema.create(
      'oauth_client_secrets',
      (t) => {
        t.id()
        t.string('client_id', 32)
        t.string('secret_digest', 64)
        t.string('digest_key_version', 16)
        t.string('hint', 4)
        t.bigInteger('created_at')
        t.bigInteger('expires_at').nullable()
        t.bigInteger('revoked_at').nullable()
        t.unique(['secret_digest'])
        t.index(['client_id'])
      },
      { global: true, internal: true },
    )
    schema.create(
      'oauth_grants',
      (t) => {
        t.string('id', 22).primary()
        t.string('kind', 24)
        t.string('client_id', 32)
        t.string('subject_id', 128).nullable()
        t.string('bound_tenant_id', 36).nullable()
        t.text('scopes')
        t.bigInteger('created_at')
        t.bigInteger('last_used_at').nullable()
        t.bigInteger('expires_at').nullable()
        t.bigInteger('revoked_at').nullable()
        t.string('revoked_reason', 32).nullable()
        t.index(['client_id'])
        t.index(['subject_id', 'client_id'])
        t.index(['bound_tenant_id'])
        t.index(['expires_at'])
      },
      { global: true, internal: true },
    )
    schema.create(
      'oauth_revoked_tokens',
      (t) => {
        t.string('jti', 22).primary()
        t.bigInteger('expires_at')
        t.index(['expires_at'])
      },
      { global: true, internal: true },
    )
    schema.create(
      'oauth_signing_keys',
      (t) => {
        t.string('kid', 64).primary()
        t.string('alg', 8)
        t.text('public_jwk')
        t.text('private_jwk_sealed')
        t.string('state', 10)
        t.bigInteger('created_at')
        t.bigInteger('activated_at')
        t.bigInteger('retired_at').nullable()
        t.index(['alg', 'state'])
      },
      { global: true, internal: true },
    )
  },
  down(schema) {
    schema.dropIfExists('oauth_signing_keys')
    schema.dropIfExists('oauth_revoked_tokens')
    schema.dropIfExists('oauth_grants')
    schema.dropIfExists('oauth_client_secrets')
    schema.dropIfExists('oauth_clients')
  },
})
`
}
