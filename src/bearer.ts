/**
 * The `oauth.bearer` `http.onRequest` handler (`after: 'auth.identity'`, RFC-0031 §4.4): turns a
 * client-credentials access token into a `service` actor.
 *
 * **Registered only when the framework enforces `Actor.ceiling`** (`seams.ts`). Until then it
 * would hand the client every permission of its roles regardless of its scopes, so the provider
 * leaves it off and says so at boot. It is built and tested now so that switching it on is a
 * one-line change in the release that ships the ceiling.
 *
 * - Runs only when no earlier handler identified the caller and the `Authorization` header holds a
 *   JWT whose header `typ` is `at+jwt` (anything else is left to other handlers).
 * - Tokens only in the `Authorization` header, never the query string.
 * - The actor: id `oauth-client:<client id>`, `type: 'service'`, the client's operator-assigned
 *   roles, `ceiling` = the granted scopes' permissions, and **never `permissions`** (in auth that
 *   would be an unconditional allow). A tenant client's actor gets its owner tenant, set on both
 *   the actor and the payload's `tenant`.
 * - A token that fails verification answers `401 invalid_token` with no reason.
 * - User tokens (milestone B) are refused here until `IdentityDirectory` exists.
 *
 * @module
 */
import type { TenantContext } from '@strutvane/framework/contracts'
import type { HttpRequestHookPayload } from '@strutvane/framework/http'
import { isAccessTokenTyp } from './access-token.ts'
import { OAuthError } from './errors.ts'
import type { HookStop } from './http/endpoints.ts'
import { oauthErrorResponse } from './http/respond.ts'
import type { MessageCatalog } from './messages.ts'
import { ceilingOf } from './scopes.ts'
import type { ActorWithCeiling } from './seams.ts'
import type { OAuthServerSettings } from './settings.ts'
import { CLIENT_SUBJECT_PREFIX, type TokenService } from './token-service.ts'

/** What the bearer handler needs. */
export interface BearerDeps {
  readonly settings: OAuthServerSettings
  readonly tokens: () => TokenService
  readonly catalog: MessageCatalog
  /** The tenant context for a tenant id (the app's tenancy strategy). */
  readonly tenantContext: (tenantId: string) => TenantContext
}

/**
 * The `oauth.bearer` handler (see the module docs).
 *
 * @example
 * hooks.on(HTTP_HOOKS.request, createBearer(deps), { name: 'oauth.bearer', after: 'auth.identity' })
 */
export function createBearer(
  deps: BearerDeps,
): (
  payload: HttpRequestHookPayload,
  control?: HookStop,
) => Promise<HttpRequestHookPayload | undefined> {
  return async (payload, control) => {
    if (payload.response !== undefined || payload.actor !== null) return undefined
    const jwt = bearerJwt(payload.request)
    if (jwt === undefined) return undefined
    const unauthorized = (): HttpRequestHookPayload => {
      control?.stop()
      return {
        ...payload,
        response: oauthErrorResponse(new OAuthError('oauth_invalid_token'), deps.catalog),
      }
    }
    const verified = await deps.tokens().verify(jwt)
    if (verified === null || !verified.claims.sub.startsWith(CLIENT_SUBJECT_PREFIX))
      return unauthorized()
    const { claims, client } = verified
    const tenantId = claims.tenant
    const actor: ActorWithCeiling = {
      id: `${CLIENT_SUBJECT_PREFIX}${client.clientId}`,
      type: 'service',
      roles: client.roles,
      attrs: { oauthClient: client.clientId, oauthScopes: claims.scopes.join(' ') },
      ceiling: ceilingOf(claims.scopes, deps.settings.scopes),
      ...(tenantId === undefined ? {} : { tenantId }),
    }
    return {
      ...payload,
      actor,
      tenant: tenantId === undefined ? undefined : deps.tenantContext(tenantId),
    }
  }
}

/** The JWT in `Authorization: Bearer …`, when its header says it is an access token. */
function bearerJwt(request: Request): string | undefined {
  const header = request.headers.get('authorization')
  const match =
    header === null
      ? null
      : /^Bearer ([A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+)$/i.exec(header.trim())
  const jwt = match?.[1]
  if (jwt === undefined || jwt.length > 4_096) return undefined
  try {
    const head = JSON.parse(
      Buffer.from(jwt.slice(0, jwt.indexOf('.')), 'base64url').toString('utf8'),
    ) as unknown
    return typeof head === 'object' &&
      head !== null &&
      isAccessTokenTyp((head as { readonly typ?: unknown }).typ)
      ? jwt
      : undefined
  } catch {
    return undefined
  }
}
