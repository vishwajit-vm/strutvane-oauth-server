/**
 * Seams for framework contracts RFC-0031 needs but framework 0.5.x does not have yet. Each is the
 * smallest local stand-in, so that when the framework ships the contract only this file (and the
 * code behind each flag) changes. Every one is listed in NEXT.md.
 *
 * 1. **`Actor.ceiling` and its enforcement** (RFC-0031 §4.3): scopes must cap what a token's actor
 *    may do. Framework 0.5.x has no `ceiling` on `Actor` and no wrapper around
 *    `PermissionProviderToken` that applies one. Without enforcement, a client-credentials actor
 *    would get every permission of its roles, whatever scopes it was granted. So the `oauth.bearer`
 *    hook **stays off** (fail closed) until the framework enforces ceilings; apps verify tokens
 *    themselves through `OAuthServerToken.verifyAccessToken`, which returns the granted scopes.
 * 2. **`IdentityDirectory`** (RFC-0031 §4.2): needed for user tokens (milestone B). Not used here.
 * 3. **The AEAD `seal` / `openSealed` helper**: see `keys/sealer.ts`.
 *
 * @module
 */
import type { Actor } from '@strutvane/framework/contracts'

/**
 * An actor carrying a ceiling (RFC-0031 §4.3), until `Actor` has the field.
 *
 * @example
 * const actor: ActorWithCeiling = { id: 'oauth-client:svc_…', type: 'service', roles: [], attrs: {}, ceiling: ['invoice.view'] }
 */
export type ActorWithCeiling = Actor & { readonly ceiling: readonly string[] }

/**
 * Does the framework enforce `Actor.ceiling`? `false` for every framework release so far. Turn it
 * on only in the release that ships the ceiling wrapper and its contract test (RFC-0031 §4.3).
 *
 * @example
 * if (frameworkEnforcesCeiling()) hooks.on(HTTP_HOOKS.request, bearer, { name: 'oauth.bearer', after: 'auth.identity' })
 */
export function frameworkEnforcesCeiling(): boolean {
  return false
}
