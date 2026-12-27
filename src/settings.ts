/**
 * `config/oauth-server.ts`: where the endpoints live, the issuer, token lifetimes, the signing
 * algorithm, the app's scopes and the rate limits.
 *
 * The file is plain data (read from `.env` through `defineConfig`), so it can be cached with
 * `node strut config:cache`. Every key is checked here once, at boot: an unknown key or a value of
 * the wrong shape is an error naming the setting, because a typo in a security setting
 * (`accesTokenTtl`) would otherwise quietly fall back to a default the app didn't choose.
 * Signing keys are never configured here (nor in `.env`): they live in the database, encrypted
 * with the app key, and are made by `node strut oauth:keys:rotate`.
 *
 * @module
 */
import { configError } from './errors.ts'
import { type MessageCatalog, OAUTH_MESSAGES_EN } from './messages.ts'

/** The key `config/oauth-server.ts` is read under (`config/index.ts` lists it so). */
export const CONFIG_KEY = 'oauthServer'

/** The signing algorithms offered for ID tokens (all use SHA-256, so `at_hash` is one rule). */
export const SIGNING_ALGORITHMS = ['RS256', 'PS256', 'ES256'] as const

/**
 * An ID-token signing algorithm.
 *
 * @example
 * const alg: SigningAlgorithm = 'ES256'
 */
export type SigningAlgorithm = (typeof SIGNING_ALGORITHMS)[number]

/** The OpenID Connect scopes the server always knows. */
export const BUILTIN_SCOPES = ['openid', 'profile', 'email', 'offline_access'] as const

/**
 * Lifetimes, in seconds.
 *
 * @example
 * const ttl: TtlSettings = { accessToken: 3600, refreshToken: 2_592_000, authCode: 60, idToken: 3600, authorizeForm: 600 }
 */
export interface TtlSettings {
  /** Access tokens (default 3600, 60 to 86 400). */
  readonly accessToken: number
  /** Refresh tokens (default 30 days, 300 to 365 days). Each use rotates it. */
  readonly refreshToken: number
  /** Authorization codes (default 60, 10 to 600; RFC 9700 asks for short). */
  readonly authCode: number
  /** ID tokens (default 3600, 60 to 86 400). */
  readonly idToken: number
  /** How long the consent form stays valid (default 600, 60 to 3600). */
  readonly authorizeForm: number
}

/**
 * Requests per minute, per client (token, revoke, introspect) or per user (authorize, userinfo;
 * per address for guests).
 *
 * @example
 * const limits: RateLimitSettings = { token: 60, authorize: 30, revoke: 60, introspect: 300, userinfo: 120 }
 */
export interface RateLimitSettings {
  readonly token: number
  readonly authorize: number
  readonly revoke: number
  readonly introspect: number
  readonly userinfo: number
}

/**
 * The resolved settings.
 *
 * @example
 * const settings = resolveSettings(app.configRepository.get('oauthServer'))
 */
export interface OAuthServerSettings {
  /** Serve the endpoints (default `true`). Off: no route, no command side effects. */
  readonly enabled: boolean
  /** The issuer URL, or `undefined` to use the app URL (`APP_URL`). */
  readonly issuer: string | undefined
  /** Where the OAuth endpoints are mounted (default `/oauth`). */
  readonly path: string
  /** Where a signed-out user is sent from `/oauth/authorize` (a path on this app). */
  readonly loginUrl: string
  /** The query parameter that carries the way back to the login page (default `redirect`). */
  readonly loginRedirectParam: string
  readonly ttl: TtlSettings
  /** The ID-token signing algorithm for new keys (default `RS256`, which every client accepts). */
  readonly algorithm: SigningAlgorithm
  /** The app's own scopes: name → what it lets a client do (shown on the consent screen). */
  readonly scopes: Readonly<Record<string, string>>
  /** Scopes granted when a request names none (default none). */
  readonly defaultScopes: readonly string[]
  /** Remember a user's approval per client, so the next sign-in skips the screen (default `true`). */
  readonly rememberConsent: boolean
  readonly rateLimits: RateLimitSettings
  /** The largest form body the token, revoke and introspect endpoints read (default 16 KiB). */
  readonly maxBodyBytes: number
  /** Catalog overrides (translations). */
  readonly messages: MessageCatalog
}

const DEFAULTS = {
  ttl: { accessToken: 3_600, refreshToken: 2_592_000, authCode: 60, idToken: 3_600, authorizeForm: 600 },
  rateLimits: { token: 60, authorize: 30, revoke: 60, introspect: 300, userinfo: 120 },
} as const

const TTL_RANGES: Readonly<Record<keyof TtlSettings, readonly [number, number]>> = {
  accessToken: [60, 86_400],
  refreshToken: [300, 31_536_000],
  authCode: [10, 600],
  idToken: [60, 86_400],
  authorizeForm: [60, 3_600],
}

const TOP_KEYS = [
  'enabled',
  'issuer',
  'path',
  'loginUrl',
  'loginRedirectParam',
  'ttl',
  'algorithm',
  'scopes',
  'defaultScopes',
  'rememberConsent',
  'rateLimits',
  'maxBodyBytes',
  'messages',
] as const

/** A custom scope name: printable, no spaces or quotes (RFC 6749 §3.3 scope-token, narrowed). */
export const SCOPE_NAME = /^[A-Za-z][A-Za-z0-9:._/-]{0,63}$/

/**
 * Validate `config/oauth-server.ts` (or nothing, for the defaults).
 *
 * @throws OAuthError `oauth_invalid_config`, naming the setting.
 * @example
 * resolveSettings({ scopes: { 'orders:read': 'Read your orders' } })
 */
export function resolveSettings(input: unknown): OAuthServerSettings {
  const raw = record(input ?? {}, 'the config')
  unknownKeys(raw, TOP_KEYS, '')
  const scopes = resolveScopes(raw['scopes'])
  const known = new Set<string>([...BUILTIN_SCOPES, ...Object.keys(scopes)])
  const defaultScopes = stringList(raw['defaultScopes'], 'defaultScopes')
  for (const scope of defaultScopes)
    if (!known.has(scope)) throw configError(`defaultScopes names "${scope}", which is not a scope`)
  return {
    enabled: bool(raw['enabled'], 'enabled', true),
    issuer: resolveIssuer(raw['issuer']),
    path: resolvePath(raw['path']),
    loginUrl: resolveLoginUrl(raw['loginUrl']),
    loginRedirectParam: resolveParamName(raw['loginRedirectParam']),
    ttl: resolveTtl(raw['ttl']),
    algorithm: resolveAlgorithm(raw['algorithm']),
    scopes,
    defaultScopes,
    rememberConsent: bool(raw['rememberConsent'], 'rememberConsent', true),
    rateLimits: resolveLimits(raw['rateLimits']),
    maxBodyBytes: int(raw['maxBodyBytes'], 'maxBodyBytes', 16_384, 1_024, 1_048_576),
    messages: resolveMessages(raw['messages']),
  }
}

/**
 * The issuer from the setting, or from the app URL: an absolute `https` URL (plain `http` only on
 * a loopback host, for local development) with no path, query or fragment, without a trailing
 * slash. A path is refused in 0.1 because the discovery documents are served at the root.
 *
 * @throws OAuthError `oauth_invalid_config`.
 * @example
 * normalizeIssuer('https://id.example.com/') // 'https://id.example.com'
 */
export function normalizeIssuer(value: string, setting = 'issuer'): string {
  let url: URL
  try {
    url = new URL(value)
  } catch {
    throw configError(`${setting} must be an absolute URL, such as https://id.example.com`)
  }
  const loopback = ['localhost', '127.0.0.1', '[::1]'].includes(url.hostname)
  if (url.protocol !== 'https:' && !(url.protocol === 'http:' && loopback))
    throw configError(`${setting} must use https (plain http only on localhost)`)
  if (url.username !== '' || url.password !== '' || url.search !== '' || url.hash !== '')
    throw configError(`${setting} must not carry credentials, a query or a fragment`)
  if (url.pathname !== '/' && url.pathname !== '')
    throw configError(`${setting} must be an origin without a path (the discovery documents are served at /.well-known)`)
  return url.origin
}

function resolveIssuer(value: unknown): string | undefined {
  if (value === undefined || value === null || value === '') return undefined
  if (typeof value !== 'string') throw configError('issuer must be a URL string')
  return normalizeIssuer(value)
}

function resolvePath(value: unknown): string {
  if (value === undefined) return '/oauth'
  if (typeof value !== 'string' || !/^\/[a-z0-9][a-z0-9/_-]{0,62}$/.test(value) || value.endsWith('/') || value.includes('//'))
    throw configError('path must be a path such as /oauth (lowercase, no trailing slash)')
  return value
}

/**
 * Only a path on this app: an absolute URL (or `//host`, or a backslash that browsers read as a
 * slash) here would turn the authorization endpoint into an open redirect.
 */
function resolveLoginUrl(value: unknown): string {
  if (value === undefined || value === '') return '/login'
  if (
    typeof value !== 'string' ||
    !value.startsWith('/') ||
    value.startsWith('//') ||
    value.length > 512 ||
    /[\\\s\u0000-\u001f\u007f]/.test(value)
  )
    throw configError('loginUrl must be a path on this app, such as /login (never a full URL)')
  return value
}

function resolveParamName(value: unknown): string {
  if (value === undefined) return 'redirect'
  if (typeof value !== 'string' || !/^[A-Za-z_][A-Za-z0-9_-]{0,31}$/.test(value))
    throw configError('loginRedirectParam must be a query parameter name, such as redirect')
  return value
}

function resolveTtl(value: unknown): TtlSettings {
  const raw = record(value ?? {}, 'ttl')
  unknownKeys(raw, Object.keys(TTL_RANGES), 'ttl.')
  const out = { ...DEFAULTS.ttl } as Record<keyof TtlSettings, number>
  for (const key of Object.keys(TTL_RANGES) as (keyof TtlSettings)[]) {
    const [min, max] = TTL_RANGES[key]
    out[key] = int(raw[key], `ttl.${key}`, DEFAULTS.ttl[key], min, max)
  }
  return out
}

function resolveAlgorithm(value: unknown): SigningAlgorithm {
  if (value === undefined) return 'RS256'
  const found = SIGNING_ALGORITHMS.find((alg) => alg === value)
  if (found === undefined)
    throw configError(`algorithm must be one of ${SIGNING_ALGORITHMS.join(', ')}`)
  return found
}

function resolveScopes(value: unknown): Readonly<Record<string, string>> {
  const raw = record(value ?? {}, 'scopes')
  const out = Object.create(null) as Record<string, string>
  for (const [name, description] of Object.entries(raw)) {
    if (!SCOPE_NAME.test(name))
      throw configError(`scopes: "${name.slice(0, 64)}" is not a valid scope name (letters, digits, : . _ / -)`)
    if ((BUILTIN_SCOPES as readonly string[]).includes(name))
      throw configError(`scopes: "${name}" is built in; leave it out`)
    if (typeof description !== 'string' || description.length === 0 || description.length > 200)
      throw configError(`scopes.${name} must be a description of at most 200 characters`)
    out[name] = description
  }
  return Object.freeze(out)
}

function resolveLimits(value: unknown): RateLimitSettings {
  const raw = record(value ?? {}, 'rateLimits')
  const keys = Object.keys(DEFAULTS.rateLimits) as (keyof RateLimitSettings)[]
  unknownKeys(raw, keys, 'rateLimits.')
  const out = { ...DEFAULTS.rateLimits } as Record<keyof RateLimitSettings, number>
  for (const key of keys)
    out[key] = int(raw[key], `rateLimits.${key}`, DEFAULTS.rateLimits[key], 1, 100_000)
  return out
}

function resolveMessages(value: unknown): MessageCatalog {
  const raw = record(value ?? {}, 'messages')
  const out = Object.create(null) as Record<string, string>
  for (const [key, text] of Object.entries(raw)) {
    if (!Object.hasOwn(OAUTH_MESSAGES_EN, key))
      throw configError(`messages: "${key.slice(0, 80)}" is not a message key`)
    if (typeof text !== 'string') throw configError(`messages.${key} must be a string`)
    out[key] = text
  }
  return Object.freeze(out)
}

function record(value: unknown, name: string): Readonly<Record<string, unknown>> {
  if (typeof value !== 'object' || value === null || Array.isArray(value))
    throw configError(`${name} must be an object`)
  return value as Readonly<Record<string, unknown>>
}

function unknownKeys(raw: Readonly<Record<string, unknown>>, allowed: readonly string[], prefix: string): void {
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

function stringList(value: unknown, name: string): readonly string[] {
  if (value === undefined) return []
  if (!Array.isArray(value) || value.some((item) => typeof item !== 'string'))
    throw configError(`${name} must be a list of strings`)
  return Object.freeze([...new Set(value as string[])])
}
