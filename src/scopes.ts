/**
 * Scopes (RFC-0031 §4.3, §11.2): the scope map's boot check, parsing a request's `scope`, and the
 * ceiling a set of granted scopes adds up to.
 *
 * **Scopes are a ceiling, not a grant.** A scope maps to permission patterns; a token may do at
 * most the union of its scopes' permissions, and never more than its actor may do anyway. So the
 * map is checked strictly at boot: `*` is refused, and so is any permission on an identity,
 * authorization, tenancy or audit resource (the role map's `wildcardExclude`) unless the scope is
 * `operatorOnly`, which only operator-made platform clients may hold.
 *
 * @module
 */
import { OAuthError } from './errors.ts'
import { OIDC_SCOPES, PERMISSION, type ScopeSettings } from './settings.ts'

/** RFC 6749 §3.3: scope-token = 1*NQCHAR (%x21 / %x23-5B / %x5D-7E). */
const SCOPE_TOKEN = /^[\x21\x23-\x5b\x5d-\x7e]{1,64}$/

/** The longest `scope` parameter read (RFC-0031 §5.1). */
export const MAX_SCOPE_LENGTH = 1_024

/** The most scopes one request may name. */
export const MAX_SCOPES = 32

/**
 * Resources whose permissions no scope may carry unless it is `operatorOnly`: identity,
 * authorization, tenancy and audit, plus this package's own. The app's role-map
 * `wildcardExclude` is added to these at boot.
 */
export const PROTECTED_RESOURCES: readonly string[] = Object.freeze([
  'user',
  'session',
  'role',
  'permission',
  'team',
  'teamMember',
  'tenant',
  'auditEvent',
  'personalAccessToken',
  'oauthClient',
  'oauthGrant',
  'oauthConsent',
])

/**
 * Check the scope map against the protected resources.
 *
 * @throws OAuthError `oauth_invalid_scope_map`, naming the scope and the permission.
 * @example
 * checkScopeMap(settings.scopes, [...PROTECTED_RESOURCES, ...wildcardExclude])
 */
export function checkScopeMap(
  scopes: Readonly<Record<string, ScopeSettings>>,
  protectedResources: readonly string[],
): void {
  for (const [name, scope] of Object.entries(scopes))
    for (const permission of scope.permissions) {
      const fail = (detail: string): OAuthError =>
        new OAuthError('oauth_invalid_scope_map', {
          params: { detail: `scope "${name}", permission "${permission.slice(0, 80)}" ${detail}` },
          message: `config/oauth-server.ts: scope "${name}", permission "${permission.slice(0, 80)}" ${detail}`,
        })
      if (permission === '*') throw fail('is "*", which would let a token do anything')
      if (!PERMISSION.test(permission)) throw fail('is not resource.action or resource.*')
      const resource = permission.slice(0, permission.indexOf('.'))
      if (protectedResources.includes(resource) && !scope.operatorOnly)
        throw fail(
          `names the protected resource "${resource}": mark the scope operatorOnly if that is intended`,
        )
    }
}

/**
 * Split a `scope` parameter into unique scope names, in the order given.
 *
 * @throws OAuthError `oauth_invalid_scope` for a malformed or oversized list.
 * @example
 * parseScope('invoices:read  invoices:read') // ['invoices:read']
 */
export function parseScope(value: string | undefined): readonly string[] {
  if (value === undefined) return []
  if (value.length > MAX_SCOPE_LENGTH) throw new OAuthError('oauth_invalid_scope')
  const out: string[] = []
  for (const name of value.split(' ')) {
    if (name === '') continue
    if (!SCOPE_TOKEN.test(name)) throw new OAuthError('oauth_invalid_scope')
    if (!out.includes(name)) out.push(name)
  }
  if (out.length > MAX_SCOPES) throw new OAuthError('oauth_invalid_scope')
  return out
}

/**
 * Who would hold a scope: a platform client (no owner tenant) or a tenant client, and whether
 * tenancy is on in the app.
 *
 * @example
 * const holder: ScopeHolder = { platform: client.ownerTenantId === undefined, tenancy: true }
 */
export interface ScopeHolder {
  readonly platform: boolean
  readonly tenancy: boolean
}

/**
 * Why `holder` may not hold scope `name` under the current map, or `undefined` when it may. The
 * one place these rules live: they are checked when a client is made, again when a token is
 * issued, and again when one is verified, so a later change to the map (a scope made
 * `operatorOnly`, or no longer `platform`) applies to existing clients and tokens at once.
 *
 * - an OpenID Connect scope needs a user, and client credentials have none;
 * - a scope must be in the map;
 * - only platform clients may hold an `operatorOnly` scope (RFC-0031 §4.3);
 * - with tenancy on, a platform client acts outside every tenant, so it may hold only scopes
 *   marked `platform` or `operatorOnly` (RFC-0031 §5.3 step 6).
 *
 * @example
 * scopeRefusal('admin:users', map, { platform: false, tenancy: true }) // 'is operatorOnly'
 */
export function scopeRefusal(
  name: string,
  map: Readonly<Record<string, ScopeSettings>>,
  holder: ScopeHolder,
): string | undefined {
  if ((OIDC_SCOPES as readonly string[]).includes(name))
    return 'needs a user, and client credentials have none'
  const scope = Object.hasOwn(map, name) ? map[name] : undefined
  if (scope === undefined) return 'is not in config/oauth-server.ts'
  if (scope.operatorOnly && !holder.platform)
    return 'is operatorOnly, which only platform clients may hold'
  if (holder.platform && holder.tenancy && !scope.platform && !scope.operatorOnly)
    return 'is not marked platform: true, which a client without a tenant needs'
  return undefined
}

/**
 * The scopes a client-credentials request gets: what it named (each one in the client's
 * allow-list and allowed by {@link scopeRefusal}), or every allowed scope of the allow-list when
 * it named none.
 *
 * @throws OAuthError `oauth_invalid_scope` for a refused scope (the answer names none).
 * @example
 * clientCredentialsScopes(['invoices:read'], client.scopes, settings.scopes, holder)
 */
export function clientCredentialsScopes(
  requested: readonly string[],
  allowed: readonly string[],
  map: Readonly<Record<string, ScopeSettings>>,
  holder: ScopeHolder,
): readonly string[] {
  const usable = allowed.filter((name) => scopeRefusal(name, map, holder) === undefined)
  if (requested.length === 0) return usable
  for (const name of requested)
    if (!usable.includes(name)) throw new OAuthError('oauth_invalid_scope')
  return requested
}

/**
 * The scopes a token may still use: those it carries that are also in its grant and its client's
 * current allow-list, and still allowed by {@link scopeRefusal}. A token signed with a leaked key
 * can't add scopes, and a change to the map or the client narrows existing tokens at once.
 *
 * @example
 * effectiveScopes(claims.scopes, [grant.scopes, client.scopes], map, holder)
 */
export function effectiveScopes(
  carried: readonly string[],
  limits: readonly (readonly string[])[],
  map: Readonly<Record<string, ScopeSettings>>,
  holder: ScopeHolder,
): readonly string[] {
  return carried.filter(
    (name) =>
      limits.every((limit) => limit.includes(name)) &&
      scopeRefusal(name, map, holder) === undefined,
  )
}

/**
 * The ceiling of a set of scopes: the union of their permissions. OIDC scopes add nothing, and a
 * scope missing from the map (removed from config since the grant) adds nothing (fail closed).
 *
 * @example
 * ceilingOf(['invoices:read'], map) // ['invoice.viewAny', 'invoice.view']
 */
export function ceilingOf(
  scopes: readonly string[],
  map: Readonly<Record<string, ScopeSettings>>,
): readonly string[] {
  const out = new Set<string>()
  for (const name of scopes)
    if (Object.hasOwn(map, name)) for (const p of map[name]?.permissions ?? []) out.add(p)
  return [...out]
}
