/**
 * The protocol operations (RFC-0031 §5.3, §5.4): issuing client-credentials tokens, verifying an
 * access token completely, revocation (RFC 7009) and introspection (RFC 7662).
 *
 * Client authentication and rate limits happen before these are called (`http/endpoints.ts`);
 * every method here receives an already authenticated client.
 *
 * @module
 */
import {
  type AccessTokenClaims,
  signAccessToken,
  verifyAccessToken as verifyJwt,
} from './access-token.ts'
import { newId } from './credentials.ts'
import { OAuthError } from './errors.ts'
import type { OAuthAudit } from './events.ts'
import type { KeyRing } from './keys/key-ring.ts'
import { LEEWAY_MS } from './keys/key-store.ts'
import { clientCredentialsScopes, effectiveScopes, parseScope, type ScopeHolder } from './scopes.ts'
import type { OAuthServerSettings } from './settings.ts'
import type { ClientRecord, ClientStore } from './store/clients.ts'
import type { GrantRecord, GrantStore } from './store/grants.ts'

/** How long a grant check is trusted (RFC-0031 §5.4: a revoked token lives at most 30 s). */
export const GRANT_CACHE_MS = 30_000

/** The most grant checks kept in memory. */
const GRANT_CACHE_SIZE = 10_000

/** The prefix of a client-credentials token's `sub`. */
export const CLIENT_SUBJECT_PREFIX = 'oauth-client:'

/**
 * A successful token response (RFC 6749 §5.1).
 *
 * @example
 * const body: TokenResponse = await tokens.clientCredentials(client, form.get('scope'))
 */
export interface TokenResponse {
  readonly access_token: string
  readonly token_type: 'Bearer'
  readonly expires_in: number
  readonly scope: string
}

/**
 * An access token that passed every check, with the client it belongs to.
 *
 * @example
 * const verified = await tokens.verify(jwt)
 * verified?.claims.scopes
 */
export interface VerifiedToken {
  readonly claims: AccessTokenClaims
  readonly client: ClientRecord
}

/** What the token service needs. */
export interface TokenServiceDeps {
  readonly settings: OAuthServerSettings
  readonly issuer: string
  readonly audience: string
  readonly ring: KeyRing
  readonly clients: ClientStore
  readonly grants: GrantStore
  readonly audit: OAuthAudit
  /** Whether the app has tenancy on (decides which scopes a platform client may use). */
  readonly tenancy: boolean
  readonly now: () => number
}

/** A grant check: the grant and client when both were valid, kept {@link GRANT_CACHE_MS}. */
interface CachedCheck {
  readonly at: number
  readonly valid: { readonly grant: GrantRecord; readonly client: ClientRecord } | undefined
}

/**
 * Verification failures that happen before the signature is known to be ours. They are not
 * audited (anyone can send garbage, and auditing each would let them flood the log and the event
 * outbox); only tokens we signed and then refused are.
 */
const UNAUDITED_REASONS: ReadonlySet<string> = new Set([
  'malformed',
  'wrong_type',
  'remote_key_header',
  'unknown_key',
  'wrong_algorithm',
  'invalid',
  'missing_claims',
])

/**
 * The protocol operations.
 *
 * @example
 * const tokens = new TokenService(deps)
 * const body = await tokens.clientCredentials(client, 'invoices:read')
 */
export class TokenService {
  readonly #deps: TokenServiceDeps
  readonly #checks = new Map<string, CachedCheck>()

  constructor(deps: TokenServiceDeps) {
    this.#deps = deps
  }

  /**
   * Issue a token to an authenticated client through the client credentials grant.
   *
   * @throws OAuthError `oauth_grant_not_allowed`, `oauth_invalid_scope`, `oauth_signing_key_missing`.
   * @example
   * const body = await tokens.clientCredentials(client, form.get('scope'))
   */
  async clientCredentials(
    client: ClientRecord,
    scopeParam: string | undefined,
  ): Promise<TokenResponse> {
    const { settings, grants, clients, now } = this.#deps
    if (!client.grantTypes.includes('client_credentials'))
      throw new OAuthError('oauth_grant_not_allowed', { params: { grant: 'client_credentials' } })
    const scopes = clientCredentialsScopes(
      parseScope(scopeParam),
      client.scopes,
      settings.scopes,
      this.#holder(client),
    )
    const at = now()
    const grant = await grants.clientCredentials(
      client.clientId,
      client.ownerTenantId,
      client.scopes,
      newId(),
      at,
    )
    const { token } = await signAccessToken(
      {
        sub: `${CLIENT_SUBJECT_PREFIX}${client.clientId}`,
        clientId: client.clientId,
        scopes,
        gid: grant.id,
        tenant: grant.boundTenantId,
      },
      {
        ring: this.#deps.ring,
        issuer: this.#deps.issuer,
        audience: this.#deps.audience,
        ttlSeconds: settings.accessTokenTtl,
        now: at,
      },
    )
    await clients.touch(client.clientId, at)
    await grants.touch(grant.id, at)
    return {
      access_token: token,
      token_type: 'Bearer',
      expires_in: settings.accessTokenTtl,
      scope: scopes.join(' '),
    }
  }

  /**
   * Verify an access token completely: signature and claims (`access-token.ts`), then its grant
   * and client (cached 30 s) and the denylist. `null` for anything that fails; the reason goes to
   * the `oauth.token.rejected` audit event, never to the caller.
   *
   * @example
   * const verified = await tokens.verify(jwt)
   */
  async verify(token: string): Promise<VerifiedToken | null> {
    let reason = 'invalid'
    const claims = await this.#signed(token, (why) => {
      reason = why
    })
    if (claims === null) return UNAUDITED_REASONS.has(reason) ? null : this.#rejected(reason)
    const valid = await this.#grantCheck(claims)
    if (valid === undefined) return this.#rejected('grant_revoked', claims.clientId)
    if (await this.#deps.grants.isDenied(claims.jti))
      return this.#rejected('token_revoked', claims.clientId)
    // A token keeps only the scopes its grant and client still allow under the current map, so
    // neither a forged scope claim nor a later tightening of the map widens what it can do.
    const scopes = effectiveScopes(
      claims.scopes,
      [valid.grant.scopes, valid.client.scopes],
      this.#deps.settings.scopes,
      this.#holder(valid.client),
    )
    return { claims: { ...claims, scopes }, client: valid.client }
  }

  /**
   * Revoke a token presented by an authenticated client (RFC 7009). A client may revoke only its
   * own tokens; anything else (another client's token, an unknown or malformed one, an expired
   * one) is a silent success, so the endpoint never reveals whether a token exists.
   *
   * @example
   * await tokens.revoke(client, form.get('token'))
   */
  async revoke(client: ClientRecord, token: string): Promise<void> {
    const claims = await this.#signed(token)
    if (claims === null || claims.clientId !== client.clientId) return
    // Kept until no clock could still accept the token.
    await this.#deps.grants.denyToken(claims.jti, claims.exp * 1_000 + LEEWAY_MS)
  }

  /**
   * Introspect a token for an authenticated client allowed to (RFC 7662). Every verification step
   * applies; anything that fails is `{ "active": false }` with no reason, and an active answer
   * carries no personal claims beyond `sub`.
   *
   * @throws OAuthError `oauth_introspection_not_allowed` for a client without `introspect`.
   * @example
   * const answer = await tokens.introspect(client, form.get('token'))
   */
  async introspect(
    client: ClientRecord,
    token: string,
  ): Promise<Readonly<Record<string, unknown>>> {
    if (!client.introspect) throw new OAuthError('oauth_introspection_not_allowed')
    const verified = await this.verify(token)
    if (verified === null) return { active: false }
    const { claims } = verified
    return {
      active: true,
      token_type: 'Bearer',
      scope: claims.scopes.join(' '),
      client_id: claims.clientId,
      sub: claims.sub,
      iss: claims.iss,
      aud: claims.aud,
      iat: claims.iat,
      nbf: claims.nbf,
      exp: claims.exp,
      jti: claims.jti,
      ...(claims.tenant === undefined ? {} : { tenant: claims.tenant }),
    }
  }

  /**
   * Forget cached grant checks (after this process revoked a client or grant), so the revocation
   * takes effect here at once.
   *
   * @example
   * tokens.forgetChecks()
   */
  forgetChecks(): void {
    this.#checks.clear()
  }

  #signed(token: string, onReject?: (reason: string) => void): Promise<AccessTokenClaims | null> {
    return verifyJwt(token, {
      ring: this.#deps.ring,
      issuer: this.#deps.issuer,
      audience: this.#deps.audience,
      now: this.#deps.now(),
      ...(onReject === undefined ? {} : { onReject }),
    })
  }

  /** Who a client is, for the scope rules. */
  #holder(client: ClientRecord): ScopeHolder {
    return { platform: client.ownerTenantId === undefined, tenancy: this.#deps.tenancy }
  }

  /**
   * The token's grant and client when both are still valid and match the token: same client,
   * same tenant. The cache holds the grant itself, so the tenant is compared on every call, not
   * only on a miss.
   */
  async #grantCheck(claims: AccessTokenClaims): Promise<CachedCheck['valid']> {
    const now = this.#deps.now()
    const cached = this.#checks.get(claims.gid)
    const fresh = cached !== undefined && now - cached.at < GRANT_CACHE_MS && now >= cached.at
    const valid = fresh ? cached.valid : await this.#loadGrant(claims.gid, now)
    if (!fresh) {
      if (this.#checks.size >= GRANT_CACHE_SIZE) this.#checks.clear()
      this.#checks.set(claims.gid, { at: now, valid })
    }
    if (valid === undefined) return undefined
    if (valid.grant.clientId !== claims.clientId || valid.grant.boundTenantId !== claims.tenant)
      return undefined
    return valid
  }

  async #loadGrant(gid: string, now: number): Promise<CachedCheck['valid']> {
    const grant = await this.#deps.grants.find(gid)
    if (
      grant === undefined ||
      grant.revokedAt !== undefined ||
      (grant.expiresAt !== undefined && grant.expiresAt <= now)
    )
      return undefined
    const client = await this.#deps.clients.find(grant.clientId)
    if (client === undefined || client.revokedAt !== undefined) return undefined
    return { grant, client }
  }

  async #rejected(reason: string, clientId?: string): Promise<null> {
    await this.#deps.audit.emit('oauth.token.rejected', { reason, clientId: clientId ?? null })
    return null
  }
}
