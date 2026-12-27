/**
 * Scopes: parsing the `scope` parameter (RFC 6749 §3.3) and checking it against what the server
 * knows and what the client may ask for.
 *
 * A requested scope is granted only when it is **known** (built in, or in `config/oauth-server.ts`)
 * **and allowed for the client** (its registration). Anything else is `invalid_scope`, never a
 * silent drop: a client that asked for `orders:write` and quietly got less would misbehave later.
 *
 * @module
 */
import { OAuthError } from './errors.ts'
import { BUILTIN_SCOPES, type OAuthServerSettings } from './settings.ts'

/** RFC 6749 §3.3: scope-token = 1*NQCHAR (%x21 / %x23-5B / %x5D-7E). */
const SCOPE_TOKEN = /^[\x21\x23-\x5b\x5d-\x7e]{1,64}$/

/** The most scopes one request may name. */
export const MAX_SCOPES = 32

/**
 * Split a `scope` parameter into unique scope names, in the order given.
 *
 * @throws OAuthError `oauth_invalid_scope` for a malformed list.
 * @example
 * parseScope('openid  email openid') // ['openid', 'email']
 */
export function parseScope(value: string | undefined): readonly string[] {
  if (value === undefined) return []
  if (value.length > 2_048) throw new OAuthError('oauth_invalid_scope', { params: { scope: '…' } })
  const names = value.split(' ').filter((part) => part !== '')
  const out: string[] = []
  for (const name of names) {
    if (!SCOPE_TOKEN.test(name))
      throw new OAuthError('oauth_invalid_scope', { params: { scope: printable(name) } })
    if (!out.includes(name)) out.push(name)
  }
  if (out.length > MAX_SCOPES)
    throw new OAuthError('oauth_invalid_scope', { params: { scope: `more than ${MAX_SCOPES}` } })
  return out
}

/**
 * Is `name` a scope this server knows?
 *
 * @example
 * isKnownScope(settings, 'openid') // true
 */
export function isKnownScope(settings: OAuthServerSettings, name: string): boolean {
  return (BUILTIN_SCOPES as readonly string[]).includes(name) || Object.hasOwn(settings.scopes, name)
}

/**
 * The scopes to grant: the requested ones (or the defaults when none were named), each known and
 * allowed for the client.
 *
 * @throws OAuthError `oauth_invalid_scope`, naming the first refused scope.
 * @example
 * grantableScopes(settings, ['openid', 'orders:read'], client.scopes)
 */
export function grantableScopes(
  settings: OAuthServerSettings,
  requested: readonly string[],
  allowed: readonly string[],
): readonly string[] {
  const wanted = requested.length === 0 ? settings.defaultScopes.filter((s) => allowed.includes(s)) : requested
  for (const name of wanted)
    if (!isKnownScope(settings, name) || !allowed.includes(name))
      throw new OAuthError('oauth_invalid_scope', { params: { scope: printable(name) } })
  return wanted
}

/**
 * Is every scope of `requested` in `granted`? (A refresh may narrow its scopes, never widen them.)
 *
 * @example
 * isSubset(['email'], ['openid', 'email']) // true
 */
export function isSubset(requested: readonly string[], granted: readonly string[]): boolean {
  return requested.every((name) => granted.includes(name))
}

/**
 * Scopes as the `scope` response value.
 *
 * @example
 * formatScope(['openid', 'email']) // 'openid email'
 */
export function formatScope(scopes: readonly string[]): string {
  return scopes.join(' ')
}

/** A scope name safe to put in a message: printable ASCII, clipped. */
function printable(name: string): string {
  return name.replace(/[^\x21-\x7e]/g, '?').slice(0, 64)
}
