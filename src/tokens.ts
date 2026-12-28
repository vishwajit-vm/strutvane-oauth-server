/**
 * The container token through which an app (and later add-ons) use the OAuth server, a
 * connection the integration map allows (container tokens).
 *
 * @module
 */
import { type Token, token } from '@strutvane/framework/core'
import type { ClientAdmin } from './client-admin.ts'
import type { KeyAdmin } from './keys/key-admin.ts'
import type { TokenService, VerifiedToken } from './token-service.ts'

/**
 * The OAuth server's public service.
 *
 * @example
 * const verified = await app.make(OAuthServerToken).verifyAccessToken(jwt)
 * if (verified === null || !verified.scopes.includes('invoices:read')) return ctx.json({ error: 'forbidden' }, 403)
 */
export interface OAuthServer {
  /**
   * Verify an access token completely (signature, claims, grant, client, denylist): the check for
   * an API of this app that accepts the server's tokens, until the `oauth.bearer` hook is on.
   * `null` for anything that fails. Enforce the scopes yourself.
   */
  verifyAccessToken(token: string): Promise<VerifiedAccessToken | null>
  /**
   * Delete what no token can still need: expired denylist entries, and grants, secrets and keys
   * revoked or expired more than `afterMs` ago. Idempotent.
   */
  purge(afterMs: number): Promise<PurgeCounts>
  /** The underlying services (commands and tests). */
  readonly tokens: TokenService
  readonly clients: ClientAdmin
  readonly keys: KeyAdmin
}

/**
 * What a purge deleted.
 *
 * @example
 * const { grants } = await server.purge(30 * 86_400_000)
 */
export interface PurgeCounts {
  readonly denylist: number
  readonly grants: number
  readonly secrets: number
  readonly keys: number
}

/**
 * A verified access token, as the app sees it.
 *
 * @example
 * verified.clientId // 'svc_…'
 */
export interface VerifiedAccessToken {
  readonly subject: string
  readonly clientId: string
  readonly scopes: readonly string[]
  /** The tenant the token acts in, when its client belongs to one. */
  readonly tenantId: string | undefined
  /** The roles an operator assigned to the client. */
  readonly roles: readonly string[]
  readonly expiresAt: number
}

/**
 * Bound by `OAuthServerServiceProvider` when the package is enabled.
 *
 * @example
 * app.make(OAuthServerToken)
 */
export const OAuthServerToken: Token<OAuthServer> = token<OAuthServer>(
  'strutvane.oauth-server.service',
)

/**
 * The app-facing view of a verified token.
 *
 * @example
 * toVerifiedAccessToken(verified)
 */
export function toVerifiedAccessToken(verified: VerifiedToken): VerifiedAccessToken {
  return {
    subject: verified.claims.sub,
    clientId: verified.claims.clientId,
    scopes: verified.claims.scopes,
    tenantId: verified.claims.tenant,
    roles: verified.client.roles,
    expiresAt: verified.claims.exp * 1_000,
  }
}
