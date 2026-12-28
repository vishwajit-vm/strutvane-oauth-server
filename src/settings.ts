/**
 * `config/oauth-server.ts` (RFC-0031 §11.2): the token audience, the access-token lifetime, key
 * rotation, the scope map and the rate limits.
 *
 * The file is plain data (read from `.env` through `defineConfig`), so it can be cached with
 * `node strut config:cache`. Every key is checked here once, at boot: an unknown key or a value of
 * the wrong shape is an error naming the setting, because a typo in a security setting would
 * otherwise quietly fall back to a default the app didn't choose. No secret lives here or in
 * `.env`: client secrets are keyed digests and signing keys are sealed, both in the database.
 *
 * @module
 */
import { configError } from './errors.ts'
import { type MessageCatalog, OAUTH_MESSAGES_EN } from './messages.ts'

/** The key `config/oauth-server.ts` is read under (`config/index.ts` lists it so). */
export const CONFIG_KEY = 'oauthServer'

/** The OpenID Connect scopes the server always knows; they map to no permission (§4.3). */
export const OIDC_SCOPES = ['openid', 'profile', 'email', 'offline_access'] as const

/**
 * One scope of the app: the permissions it allows at most (a ceiling, §4.3) and what it means.
 *
 * @example
 * const scope: ScopeSettings = { permissions: ['invoice.viewAny', 'invoice.view'], description: 'Read your invoices', platform: false, operatorOnly: false }
 */
export interface ScopeSettings {
  /** Permission patterns (`invoice.view`, `invoice.*`); never `*`. */
  readonly permissions: readonly string[]
  /** What the scope lets a client do, in plain language (a catalog key or the text itself). */
  readonly description: string
  /** May be granted without a tenant (§5.3 step 6). Default `false`. */
  readonly platform: boolean
  /** May name identity, authorization, tenancy or audit resources; operator-made platform clients only. */
  readonly operatorOnly: boolean
}

/**
 * Requests per minute (§10.1).
 *
 * @example
 * const limits: RateLimitSettings = { token: 60, tokenFailures: 20, revoke: 60, introspect: 600 }
 */
export interface RateLimitSettings {
  /** Token requests per authenticated client. */
  readonly token: number
  /** Failed client authentications per address (any endpoint). */
  readonly tokenFailures: number
  /** Revocation requests per authenticated client. */
  readonly revoke: number
  /** Introspection requests per authenticated client. */
  readonly introspect: number
}

/**
 * Signing-key rotation (§7).
 *
 * @example
 * const keys: KeySettings = { rotationDays: 90, prepublishHours: 24 }
 */
export interface KeySettings {
  /** Days between scheduled rotations (default 90, 7 to 365). */
  readonly rotationDays: number
  /** Hours a new key is published before it signs (default 24, 0 to 168): longer than any JWKS cache. */
  readonly prepublishHours: number
}

/**
 * The resolved settings.
 *
 * @example
 * const settings = resolveSettings(app.configRepository.get('oauthServer'))
 */
export interface OAuthServerSettings {
  /** Serve the endpoints (default `true`). Off: no hook, no schedule; commands still work. */
  readonly enabled: boolean
  /** The access tokens' `aud`, or `undefined` for the issuer (the `APP_URL` origin). */
  readonly audience: string | undefined
  /** Access-token lifetime in seconds (default 600, 60 to 3600). */
  readonly accessTokenTtl: number
  readonly keys: KeySettings
  /** The app's scopes by name. */
  readonly scopes: Readonly<Record<string, ScopeSettings>>
  readonly rateLimits: RateLimitSettings
  /** Catalog overrides (translations). */
  readonly messages: MessageCatalog
}

const TOP_KEYS = ['enabled', 'audience', 'ttl', 'keys', 'scopes', 'rateLimits', 'messages']

const RATE_DEFAULTS: RateLimitSettings = {
  token: 60,
  tokenFailures: 20,
  revoke: 60,
  introspect: 600,
}

/** A scope name: printable, no spaces or quotes (RFC 6749 §3.3 scope-token, narrowed). */
export const SCOPE_NAME: RegExp = /^[A-Za-z][A-Za-z0-9:._/-]{0,63}$/

/** A permission pattern: `resource.action` or `resource.*` (the role map's syntax). */
export const PERMISSION: RegExp = /^[a-z][A-Za-z0-9]{0,63}\.(\*|[a-z][A-Za-z0-9-]{0,63})$/

/**
 * Validate `config/oauth-server.ts` (or nothing, for the defaults).
 *
 * @throws OAuthError `oauth_invalid_config`, naming the setting.
 * @example
 * resolveSettings({ scopes: { 'invoices:read': { permissions: ['invoice.view'], description: 'Read your invoices' } } })
 */
export function resolveSettings(input: unknown): OAuthServerSettings {
  const raw = record(input ?? {}, 'the config')
  unknownKeys(raw, TOP_KEYS, '')
  const ttl = record(raw['ttl'] ?? {}, 'ttl')
  unknownKeys(ttl, ['accessToken'], 'ttl.')
  const keys = record(raw['keys'] ?? {}, 'keys')
  unknownKeys(keys, ['rotationDays', 'prepublishHours'], 'keys.')
  return {
    enabled: bool(raw['enabled'], 'enabled', true),
    audience: resolveAudience(raw['audience']),
    accessTokenTtl: int(ttl['accessToken'], 'ttl.accessToken', 600, 60, 3_600),
    keys: {
      rotationDays: int(keys['rotationDays'], 'keys.rotationDays', 90, 7, 365),
      prepublishHours: int(keys['prepublishHours'], 'keys.prepublishHours', 24, 0, 168),
    },
    scopes: resolveScopes(raw['scopes']),
    rateLimits: resolveLimits(raw['rateLimits']),
    messages: resolveMessages(raw['messages']),
  }
}

/**
 * The issuer: the `APP_URL` origin (never the request's `Host` or `X-Forwarded-Host`, RFC 9700
 * §4.13). `https`, except in a `local` or `testing` environment. A path is refused in 0.1, because
 * RFC 8414 and OIDC put the metadata in different places for an issuer with a path (§3.2).
 *
 * @throws OAuthError `oauth_invalid_config`.
 * @example
 * issuerFrom('https://id.example.com/', 'production') // 'https://id.example.com'
 */
export function issuerFrom(appUrl: string | undefined, environment: string): string {
  if (appUrl === undefined || appUrl === '')
    throw configError('APP_URL is not set: the OAuth issuer is the APP_URL origin')
  let url: URL
  try {
    url = new URL(appUrl)
  } catch {
    throw configError('APP_URL must be an absolute URL, such as https://app.example.com')
  }
  const relaxed = environment === 'local' || environment === 'testing'
  if (url.protocol !== 'https:' && !(relaxed && url.protocol === 'http:'))
    throw configError('APP_URL must use https outside APP_ENV=local (the OAuth issuer is public)')
  if (url.username !== '' || url.password !== '' || url.search !== '' || url.hash !== '')
    throw configError('APP_URL must not carry credentials, a query or a fragment')
  if (url.pathname !== '/' && url.pathname !== '')
    throw configError(
      'APP_URL must be an origin without a path while the OAuth server is installed (RFC-0031 §3.2)',
    )
  return url.origin
}

function resolveAudience(value: unknown): string | undefined {
  if (value === undefined || value === null || value === '') return undefined
  if (
    typeof value !== 'string' ||
    value.length > 512 ||
    /\s/.test(value) ||
    hasControlCharacter(value)
  )
    throw configError('audience must be a resource identifier such as https://api.example.com')
  return value
}

function resolveScopes(value: unknown): Readonly<Record<string, ScopeSettings>> {
  const raw = record(value ?? {}, 'scopes')
  const out = Object.create(null) as Record<string, ScopeSettings>
  for (const [name, entry] of Object.entries(raw)) {
    if (!SCOPE_NAME.test(name))
      throw configError(
        `scopes: "${name.slice(0, 64)}" is not a valid scope name (letters, digits, : . _ / -)`,
      )
    if ((OIDC_SCOPES as readonly string[]).includes(name))
      throw configError(
        `scopes: "${name}" is an OpenID Connect scope and is built in; leave it out`,
      )
    const scope = record(entry, `scopes.${name}`)
    unknownKeys(
      scope,
      ['permissions', 'description', 'platform', 'operatorOnly'],
      `scopes.${name}.`,
    )
    const permissions = scope['permissions']
    if (
      !Array.isArray(permissions) ||
      permissions.length === 0 ||
      permissions.length > 50 ||
      permissions.some((p) => typeof p !== 'string')
    )
      throw configError(`scopes.${name}.permissions must be a list of 1 to 50 permission patterns`)
    out[name] = {
      permissions: Object.freeze([...new Set(permissions as string[])]),
      description: resolveDescription(scope['description'], name),
      platform: bool(scope['platform'], `scopes.${name}.platform`, false),
      operatorOnly: bool(scope['operatorOnly'], `scopes.${name}.operatorOnly`, false),
    }
  }
  return Object.freeze(out)
}

/** A description: the text, or `{ key }` naming a catalog entry (kept as the key). */
function resolveDescription(value: unknown, name: string): string {
  const key =
    typeof value === 'object' && value !== null && !Array.isArray(value)
      ? (value as { readonly key?: unknown }).key
      : value
  if (typeof key !== 'string' || key.length === 0 || key.length > 200)
    throw configError(
      `scopes.${name}.description must be text (or { key }) of at most 200 characters`,
    )
  return key
}

function resolveLimits(value: unknown): RateLimitSettings {
  const raw = record(value ?? {}, 'rateLimits')
  const keys = Object.keys(RATE_DEFAULTS) as (keyof RateLimitSettings)[]
  unknownKeys(raw, keys, 'rateLimits.')
  const out = { ...RATE_DEFAULTS } as Record<keyof RateLimitSettings, number>
  for (const key of keys)
    out[key] = int(raw[key], `rateLimits.${key}`, RATE_DEFAULTS[key], 1, 100_000)
  return out
}

function resolveMessages(value: unknown): MessageCatalog {
  const raw = record(value ?? {}, 'messages')
  const out = Object.create(null) as Record<string, string>
  for (const [key, text] of Object.entries(raw)) {
    if (!Object.hasOwn(OAUTH_MESSAGES_EN, key))
      throw configError(`messages: "${key.slice(0, 80)}" is not a message key`)
    if (typeof text !== 'string' || text.length > 500)
      throw configError(`messages.${key} must be a string of at most 500 characters`)
    out[key] = text
  }
  return Object.freeze(out)
}

function record(value: unknown, name: string): Readonly<Record<string, unknown>> {
  if (typeof value !== 'object' || value === null || Array.isArray(value))
    throw configError(`${name} must be an object`)
  return value as Readonly<Record<string, unknown>>
}

function unknownKeys(
  raw: Readonly<Record<string, unknown>>,
  allowed: readonly string[],
  prefix: string,
): void {
  for (const key of Object.keys(raw))
    if (!allowed.includes(key)) throw configError(`unknown setting ${prefix}${key.slice(0, 64)}`)
}

function bool(value: unknown, name: string, fallback: boolean): boolean {
  if (value === undefined) return fallback
  if (typeof value !== 'boolean') throw configError(`${name} must be true or false`)
  return value
}

function int(value: unknown, name: string, fallback: number, min: number, max: number): number {
  if (value === undefined) return fallback
  if (typeof value !== 'number' || !Number.isInteger(value) || value < min || value > max)
    throw configError(`${name} must be a whole number from ${min} to ${max}`)
  return value
}

/**
 * Does `text` contain a control or format character (Unicode categories Cc and Cf: C0 and C1
 * controls such as terminal escapes, bidirectional overrides, zero-width characters) or a line or
 * paragraph separator? Such text can spoof what an operator or a user reads.
 *
 * @example
 * hasControlCharacter('a\u202Eb') // true
 */
export function hasControlCharacter(text: string): boolean {
  return /[\p{Cc}\p{Cf}\p{Zl}\p{Zp}]/u.test(text)
}
