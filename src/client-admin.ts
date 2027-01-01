/**
 * Managing clients (RFC-0031 §5.2): creating them, rotating and revoking their secrets, revoking
 * them. Used by the `oauth:client:*` commands; a management API is milestone B.
 *
 * - **Secrets are shown once.** The plain secret is returned to the caller exactly once and only
 *   its keyed digest is stored.
 * - **Scopes are checked against the scope map** when a client is made: an unknown scope, an OIDC
 *   scope (no user in client credentials) and an `operatorOnly` scope on a tenant client are
 *   refused. With tenancy on, a platform client (no owner tenant) acts outside every tenant, so it
 *   may hold only scopes marked `platform` or `operatorOnly` (RFC-0031 §5.3 step 6).
 * - **Revoking a client** revokes all its grants in the same step, so every token it holds stops
 *   verifying (within the 30-second grant cache on other servers).
 *
 * @module
 */
import { uuidv7 } from '@strutvane/framework/core'
import { newClientId, newClientSecret, secretHint } from './credentials.ts'
import type { Digests } from './digest.ts'
import { OAuthError } from './errors.ts'
import type { OAuthAudit } from './events.ts'
import { scopeRefusal } from './scopes.ts'
import { hasControlCharacter, type OAuthServerSettings } from './settings.ts'
import { type ClientRecord, type ClientStore, MAX_ACTIVE_SECRETS } from './store/clients.ts'
import type { GrantStore } from './store/grants.ts'

/** Grants milestone A can issue. */
export const SUPPORTED_GRANTS = ['client_credentials'] as const

/** The longest client name. */
export const MAX_CLIENT_NAME = 120

const ROLE = /^[A-Za-z][A-Za-z0-9_.:-]{0,63}$/
const TENANT_ID = /^[A-Za-z0-9_-]{1,36}$/

/**
 * What a new client is.
 *
 * @example
 * const input: NewClientInput = { name: 'Billing sync', scopes: ['invoices:read'], roles: ['billing'], introspect: false, ownerTenantId: undefined, createdBy: 'cli' }
 */
export interface NewClientInput {
  readonly name: string
  readonly scopes: readonly string[]
  readonly roles: readonly string[]
  readonly introspect: boolean
  readonly ownerTenantId: string | undefined
  readonly createdBy: string | undefined
  /** Days until the first secret expires; `undefined` for no expiry. */
  readonly secretDays?: number | undefined
}

/**
 * A created client and its secret (shown once).
 *
 * @example
 * const { client, secret } = await admin.create(input)
 */
export interface CreatedClient {
  readonly client: ClientRecord
  readonly secret: string
}

/** What client management needs. */
export interface ClientAdminDeps {
  readonly settings: OAuthServerSettings
  readonly clients: ClientStore
  readonly grants: GrantStore
  readonly digests: Digests
  readonly audit: OAuthAudit
  readonly now: () => number
  /** Is tenancy on in this app? */
  readonly tenancy: boolean
  /** Called after a revocation, so this process stops accepting the client's tokens at once. */
  readonly onRevoked: () => void
}

/**
 * Client management.
 *
 * @example
 * const admin = new ClientAdmin(deps)
 */
export class ClientAdmin {
  readonly #deps: ClientAdminDeps

  constructor(deps: ClientAdminDeps) {
    this.#deps = deps
  }

  /**
   * Create a confidential client-credentials client and its first secret.
   *
   * @throws OAuthError `oauth_invalid_parameter` naming the field that is wrong.
   * @example
   * const { client, secret } = await admin.create({ name: 'Billing sync', scopes: ['invoices:read'], roles: [], introspect: false, ownerTenantId: undefined, createdBy: 'cli' })
   */
  async create(input: NewClientInput): Promise<CreatedClient> {
    const name = input.name.trim()
    if (name === '' || name.length > MAX_CLIENT_NAME || hasControlCharacter(name))
      throw invalid('name', `1 to ${MAX_CLIENT_NAME} printable characters`)
    if (input.ownerTenantId !== undefined && !TENANT_ID.test(input.ownerTenantId))
      throw invalid('tenant', 'a tenant id')
    for (const role of input.roles) if (!ROLE.test(role)) throw invalid('role', 'a role name')
    // RFC-0031 §5.2: a tenant client may hold only tenant roles. The role map's scope isn't
    // readable through a framework contract yet (NEXT.md), so tenant clients get no roles at all
    // rather than any role name an operator types.
    if (input.ownerTenantId !== undefined && input.roles.length > 0)
      throw new OAuthError('oauth_invalid_parameter', {
        params: { name: 'role' },
        message:
          "A tenant client can't have roles in this release: drop --role. Its scopes decide what it may do, inside its tenant only (tenant-role checks need a framework contract first).",
      })
    if (input.roles.length > 20) throw invalid('role', 'at most 20 roles')
    this.#checkScopes(input.scopes, input.ownerTenantId === undefined)
    const now = this.#deps.now()
    const secret = newClientSecret()
    const client: ClientRecord = {
      id: uuidv7(),
      clientId: newClientId(),
      name,
      type: 'confidential',
      ownerTenantId: input.ownerTenantId,
      firstParty: false,
      introspect: input.introspect,
      grantTypes: [...SUPPORTED_GRANTS],
      scopes: [...new Set(input.scopes)],
      roles: [...new Set(input.roles)],
      redirectUris: [],
      createdBy: input.createdBy,
      createdAt: now,
      lastUsedAt: undefined,
      revokedAt: undefined,
    }
    await this.#deps.clients.create(client, {
      ...this.#deps.digests.make(secret),
      hint: secretHint(secret),
      expiresAt: expiry(now, input.secretDays),
    })
    await this.#deps.audit.emit(
      'oauth.client.created',
      { clientId: client.clientId, scopes: client.scopes.join(' '), introspect: client.introspect },
      client.ownerTenantId,
    )
    return { client, secret }
  }

  /**
   * Add a new secret to a client. The old ones keep working for `keepOldHours` (default 24, `0`
   * to end them at once), so callers can switch without downtime.
   *
   * @throws OAuthError `oauth_invalid_parameter` for an unknown or revoked client.
   * @example
   * const secret = await admin.rotateSecret('svc_…', { keepOldHours: 24 })
   */
  async rotateSecret(
    clientId: string,
    options: { readonly keepOldHours?: number; readonly secretDays?: number | undefined } = {},
  ): Promise<string> {
    const client = await this.#active(clientId)
    const now = this.#deps.now()
    const keep = options.keepOldHours ?? 24
    if (!Number.isInteger(keep) || keep < 0 || keep > 720)
      throw invalid('keep-old', 'whole hours from 0 to 720')
    // At most MAX_ACTIVE_SECRETS at once: the new one, plus the newest old one while it fades out.
    await this.#deps.clients.expireSecrets(client.clientId, now + keep * 3_600_000, now)
    const active = await this.#deps.clients.activeSecrets(client.clientId, now)
    if (active.length >= MAX_ACTIVE_SECRETS)
      await this.#deps.clients.expireSecrets(client.clientId, now, now)
    const secret = newClientSecret()
    await this.#deps.clients.addSecret(
      client.clientId,
      {
        ...this.#deps.digests.make(secret),
        hint: secretHint(secret),
        expiresAt: expiry(now, options.secretDays),
      },
      now,
    )
    await this.#deps.audit.emit(
      'oauth.client.secret_rotated',
      { clientId: client.clientId, keepOldHours: keep },
      client.ownerTenantId,
    )
    return secret
  }

  /**
   * Revoke a client and every grant it holds.
   *
   * @returns whether this call revoked it (`false` if it already was).
   * @throws OAuthError `oauth_invalid_parameter` for an unknown client.
   * @example
   * await admin.revoke('svc_…')
   */
  async revoke(clientId: string): Promise<boolean> {
    const client = await this.#deps.clients.find(clientId)
    if (client === undefined) throw invalid('client', 'an existing client id')
    const now = this.#deps.now()
    const revoked = await this.#deps.clients.revoke(clientId, now)
    const grants = await this.#deps.grants.revokeForClient(clientId, 'client_revoked', now)
    await this.#deps.clients.expireSecrets(clientId, now, now)
    this.#deps.onRevoked()
    if (revoked)
      await this.#deps.audit.emit(
        'oauth.client.revoked',
        { clientId, grants },
        client.ownerTenantId,
      )
    return revoked
  }

  /**
   * Every client (never secrets).
   *
   * @example
   * const clients = await admin.list()
   */
  list(): Promise<readonly ClientRecord[]> {
    return this.#deps.clients.list()
  }

  async #active(clientId: string): Promise<ClientRecord> {
    const client = await this.#deps.clients.find(clientId)
    if (client === undefined || client.revokedAt !== undefined)
      throw invalid('client', 'an active client id')
    return client
  }

  #checkScopes(scopes: readonly string[], platform: boolean): void {
    if (scopes.length > 32) throw invalid('scope', 'at most 32 scopes')
    for (const name of scopes) {
      const refusal = scopeRefusal(name, this.#deps.settings.scopes, {
        platform,
        tenancy: this.#deps.tenancy,
      })
      if (refusal !== undefined)
        throw invalid('scope', `a scope this client may hold ("${name.slice(0, 64)}" ${refusal})`)
    }
  }
}

function invalid(name: string, expected: string): OAuthError {
  return new OAuthError('oauth_invalid_parameter', {
    params: { name },
    message: `${name}: expected ${expected}.`,
  })
}

function expiry(now: number, days: number | undefined): number | undefined {
  if (days === undefined) return undefined
  if (!Number.isInteger(days) || days < 1 || days > 3_650)
    throw invalid('secret-days', 'whole days from 1 to 3650')
  return now + days * 86_400_000
}
