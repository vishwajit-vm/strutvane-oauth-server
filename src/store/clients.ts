/**
 * `oauth_clients` and `oauth_client_secrets` (RFC-0031 §5.2, §6).
 *
 * A client row holds no secret. Secrets live in their own rows as keyed digests (`digest.ts`),
 * at most two active per client so a secret can be rotated without downtime, each with an optional
 * expiry. The protocol path reads clients only by their exact `client_id` (§9).
 *
 * @module
 */
import { sql } from '@strutvane/framework/database'
import { type Db, flag, millis, stringList, text } from '../db.ts'
import type { Digest } from '../digest.ts'

/** Client types (§5.2). Milestone A creates confidential clients only. */
export const CLIENT_TYPES = ['confidential', 'public'] as const

/**
 * A client type.
 *
 * @example
 * const type: ClientType = 'confidential'
 */
export type ClientType = (typeof CLIENT_TYPES)[number]

/** The most active secrets a client may have at once (rotation overlap). */
export const MAX_ACTIVE_SECRETS = 2

/**
 * A client as stored.
 *
 * @example
 * const client = await clients.find('svc_…')
 */
export interface ClientRecord {
  readonly id: string
  readonly clientId: string
  readonly name: string
  readonly type: ClientType
  /** The tenant that owns the client; absent for a platform client. */
  readonly ownerTenantId: string | undefined
  readonly firstParty: boolean
  /** May call the introspection endpoint. */
  readonly introspect: boolean
  readonly grantTypes: readonly string[]
  readonly scopes: readonly string[]
  /** Role names for client-credentials tokens (operator-assigned). */
  readonly roles: readonly string[]
  readonly redirectUris: readonly string[]
  readonly createdBy: string | undefined
  readonly createdAt: number
  readonly lastUsedAt: number | undefined
  readonly revokedAt: number | undefined
}

/**
 * A client secret as stored (its digest, never the secret).
 *
 * @example
 * const [secret] = await clients.activeSecrets('svc_…', now)
 */
export interface SecretRecord extends Digest {
  readonly id: string
  readonly hint: string
  readonly createdAt: number
  readonly expiresAt: number | undefined
}

/** What a new client is made of. */
export type NewClient = Omit<ClientRecord, 'lastUsedAt' | 'revokedAt'>

const T = 'oauth_clients'
const S = 'oauth_client_secrets'

/**
 * Data access for clients and their secrets.
 *
 * @example
 * const clients = new ClientStore(db)
 */
export class ClientStore {
  readonly #db: Db

  constructor(db: Db) {
    this.#db = db
  }

  /**
   * Insert a client and, for a confidential one, its first secret, in one transaction.
   *
   * @example
   * await clients.create(client, { digest, keyId, hint, expiresAt: undefined })
   */
  async create(
    client: NewClient,
    secret:
      | (Digest & { readonly hint: string; readonly expiresAt: number | undefined })
      | undefined,
  ): Promise<void> {
    await this.#db.transaction(async () => {
      await this.#db.run(
        'oauth-server: create a client',
        sql`INSERT INTO ${sql.id(T)} (id, client_id, name, type, owner_tenant_id, first_party, introspect, grant_types, scopes, roles, redirect_uris, created_by, created_at) VALUES (${client.id}, ${client.clientId}, ${client.name}, ${client.type}, ${client.ownerTenantId ?? null}, ${client.firstParty}, ${client.introspect}, ${JSON.stringify(client.grantTypes)}, ${JSON.stringify(client.scopes)}, ${JSON.stringify(client.roles)}, ${JSON.stringify(client.redirectUris)}, ${client.createdBy ?? null}, ${client.createdAt})`,
      )
      if (secret !== undefined) await this.addSecret(client.clientId, secret, client.createdAt)
    })
  }

  /**
   * The client with this `client_id` (revoked ones included: the caller decides).
   *
   * @example
   * const client = await clients.find(clientId)
   */
  async find(clientId: string): Promise<ClientRecord | undefined> {
    const [row] = await this.#db.rows(
      'oauth-server: find a client',
      sql`SELECT * FROM ${sql.id(T)} WHERE client_id = ${clientId}`,
    )
    return row === undefined ? undefined : toClient(row)
  }

  /**
   * Every client, newest first (an operator's listing; never secrets).
   *
   * @example
   * const all = await clients.list()
   */
  async list(): Promise<readonly ClientRecord[]> {
    const rows = await this.#db.rows(
      'oauth-server: list clients',
      sql`SELECT * FROM ${sql.id(T)} ORDER BY created_at DESC, client_id`,
    )
    return rows.map(toClient)
  }

  /**
   * Mark a client revoked (once). Returns `true` when this call revoked it.
   *
   * @example
   * if (await clients.revoke(clientId, now)) await grants.revokeForClient(clientId, 'client_revoked', now)
   */
  async revoke(clientId: string, now: number): Promise<boolean> {
    const result = await this.#db.run(
      'oauth-server: revoke a client',
      sql`UPDATE ${sql.id(T)} SET revoked_at = ${now} WHERE client_id = ${clientId} AND revoked_at IS NULL`,
    )
    return result.rowsAffected > 0
  }

  /**
   * Record that the client was used, at most once a minute (a write per token would be wasteful).
   *
   * @example
   * await clients.touch(clientId, now)
   */
  async touch(clientId: string, now: number): Promise<void> {
    await this.#db.run(
      'oauth-server: record client use',
      sql`UPDATE ${sql.id(T)} SET last_used_at = ${now} WHERE client_id = ${clientId} AND (last_used_at IS NULL OR last_used_at < ${now - 60_000})`,
    )
  }

  /**
   * Add a secret to a client.
   *
   * @example
   * await clients.addSecret(clientId, { ...digests.make(secret), hint, expiresAt: undefined }, now)
   */
  async addSecret(
    clientId: string,
    secret: Digest & { readonly hint: string; readonly expiresAt: number | undefined },
    now: number,
  ): Promise<void> {
    await this.#db.run(
      'oauth-server: add a client secret',
      sql`INSERT INTO ${sql.id(S)} (client_id, secret_digest, digest_key_version, hint, created_at, expires_at) VALUES (${clientId}, ${secret.digest}, ${secret.keyId}, ${secret.hint}, ${now}, ${secret.expiresAt ?? null})`,
    )
  }

  /**
   * The client's secrets that may authenticate now (not revoked, not expired), newest first.
   *
   * @example
   * const secrets = await clients.activeSecrets(clientId, now)
   */
  async activeSecrets(clientId: string, now: number): Promise<readonly SecretRecord[]> {
    const rows = await this.#db.rows(
      'oauth-server: active client secrets',
      sql`SELECT * FROM ${sql.id(S)} WHERE client_id = ${clientId} AND revoked_at IS NULL AND (expires_at IS NULL OR expires_at > ${now}) ORDER BY id DESC`,
    )
    return rows.map((row) => ({
      id: String(row['id']),
      digest: String(row['secret_digest']),
      keyId: String(row['digest_key_version']),
      hint: String(row['hint']),
      createdAt: millis(row['created_at']) ?? 0,
      expiresAt: millis(row['expires_at']),
    }))
  }

  /**
   * Make every active secret of the client expire at `until` (revoked at once when `until` is now
   * or earlier): what rotation does to the old secrets.
   *
   * @example
   * await clients.expireSecrets(clientId, now + keepOldMs, now)
   */
  async expireSecrets(clientId: string, until: number, now: number): Promise<void> {
    if (until <= now) {
      await this.#db.run(
        'oauth-server: revoke client secrets',
        sql`UPDATE ${sql.id(S)} SET revoked_at = ${now} WHERE client_id = ${clientId} AND revoked_at IS NULL`,
      )
      return
    }
    await this.#db.run(
      'oauth-server: expire client secrets',
      sql`UPDATE ${sql.id(S)} SET expires_at = ${until} WHERE client_id = ${clientId} AND revoked_at IS NULL AND (expires_at IS NULL OR expires_at > ${until})`,
    )
  }

  /**
   * Replace a secret's digest with one under the current app key (after a successful use).
   *
   * @example
   * await clients.redigest(secret.id, digests.make(given))
   */
  async redigest(secretId: string, digest: Digest): Promise<void> {
    await this.#db.run(
      'oauth-server: re-digest a client secret',
      sql`UPDATE ${sql.id(S)} SET secret_digest = ${digest.digest}, digest_key_version = ${digest.keyId} WHERE id = ${Number(secretId)}`,
    )
  }

  /**
   * Delete secrets that expired or were revoked before `before`.
   *
   * @example
   * await clients.purgeSecrets(now - DAY)
   */
  async purgeSecrets(before: number): Promise<number> {
    const result = await this.#db.run(
      'oauth-server: purge client secrets',
      sql`DELETE FROM ${sql.id(S)} WHERE (revoked_at IS NOT NULL AND revoked_at < ${before}) OR (expires_at IS NOT NULL AND expires_at < ${before})`,
    )
    return result.rowsAffected
  }
}

function toClient(row: Readonly<Record<string, unknown>>): ClientRecord {
  const type = CLIENT_TYPES.find((candidate) => candidate === row['type'])
  return {
    id: String(row['id']),
    clientId: String(row['client_id']),
    name: String(row['name']),
    // An unknown type reads as public: the type that can't authenticate with a secret.
    type: type ?? 'public',
    ownerTenantId: text(row['owner_tenant_id']),
    firstParty: flag(row['first_party']),
    introspect: flag(row['introspect']),
    grantTypes: stringList(row['grant_types']),
    scopes: stringList(row['scopes']),
    roles: stringList(row['roles']),
    redirectUris: stringList(row['redirect_uris']),
    createdBy: text(row['created_by']),
    createdAt: millis(row['created_at']) ?? 0,
    lastUsedAt: millis(row['last_used_at']),
    revokedAt: millis(row['revoked_at']),
  }
}
