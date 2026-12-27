/**
 * `oauth_grants` and `oauth_revoked_tokens` (RFC-0031 §5.4, §6).
 *
 * **Access tokens are not stored.** Each carries its grant id (`gid`), and verification checks the
 * grant: revoking a grant (or its client) ends every token of it within the verification cache's
 * 30 seconds, and a token whose grant the server never recorded is invalid even with a valid
 * signature. A single token is revoked by putting its `jti` on the denylist until it expires.
 *
 * **Client credentials** use one grant row per (client, tenant binding), reused while active, so
 * revoking the client revokes all its tokens at once.
 *
 * @module
 */
import { sql } from '@strutvane/framework/database'
import { type Db, millis, stringList, text } from '../db.ts'

/** Why a grant was revoked (stable, for the audit). */
export type RevokeReason =
  | 'client_revoked'
  | 'admin'
  | 'refresh_reused'
  | 'code_replayed'
  | 'user_revoked'

/**
 * A grant as stored.
 *
 * @example
 * const grant = await grants.find(claims.gid)
 */
export interface GrantRecord {
  readonly id: string
  readonly kind: string
  readonly clientId: string
  readonly subjectId: string | undefined
  readonly boundTenantId: string | undefined
  readonly scopes: readonly string[]
  readonly createdAt: number
  readonly expiresAt: number | undefined
  readonly revokedAt: number | undefined
}

const G = 'oauth_grants'
const R = 'oauth_revoked_tokens'

/**
 * Data access for grants and the token denylist.
 *
 * @example
 * const grants = new GrantStore(db)
 */
export class GrantStore {
  readonly #db: Db

  constructor(db: Db) {
    this.#db = db
  }

  /**
   * The grant with this id.
   *
   * @example
   * const grant = await grants.find(gid)
   */
  async find(id: string): Promise<GrantRecord | undefined> {
    const [row] = await this.#db.rows(
      'oauth-server: find a grant',
      sql`SELECT * FROM ${sql.id(G)} WHERE id = ${id}`,
    )
    return row === undefined ? undefined : toGrant(row)
  }

  /**
   * The active client-credentials grant of a client (and tenant binding), made when there is none.
   * Its scopes are the client's allow-list at the time; each token narrows them further.
   *
   * @example
   * const grant = await grants.clientCredentials(client.clientId, client.ownerTenantId, client.scopes, newId(), now)
   */
  async clientCredentials(
    clientId: string,
    tenantId: string | undefined,
    scopes: readonly string[],
    newGrantId: string,
    now: number,
  ): Promise<GrantRecord> {
    const tenant =
      tenantId === undefined ? sql`bound_tenant_id IS NULL` : sql`bound_tenant_id = ${tenantId}`
    const find = async (): Promise<GrantRecord | undefined> => {
      const [row] = await this.#db.rows(
        'oauth-server: find a client-credentials grant',
        sql`SELECT * FROM ${sql.id(G)} WHERE client_id = ${clientId} AND kind = 'client_credentials' AND ${tenant} AND revoked_at IS NULL ORDER BY created_at DESC LIMIT 1`,
      )
      return row === undefined ? undefined : toGrant(row)
    }
    const found = await find()
    if (found !== undefined) return found
    await this.#db.run(
      'oauth-server: create a client-credentials grant',
      sql`INSERT INTO ${sql.id(G)} (id, kind, client_id, subject_id, bound_tenant_id, scopes, created_at) VALUES (${newGrantId}, 'client_credentials', ${clientId}, ${null}, ${tenantId ?? null}, ${JSON.stringify(scopes)}, ${now})`,
    )
    // Two parallel first requests may both insert: any active one is as good (all are revoked
    // together with the client), so read back the newest.
    return (await find()) ?? (await this.find(newGrantId)) ?? missing(newGrantId)
  }

  /**
   * Revoke one grant (once). Returns `true` when this call revoked it.
   *
   * @example
   * await grants.revoke(gid, 'admin', now)
   */
  async revoke(id: string, reason: RevokeReason, now: number): Promise<boolean> {
    const result = await this.#db.run(
      'oauth-server: revoke a grant',
      sql`UPDATE ${sql.id(G)} SET revoked_at = ${now}, revoked_reason = ${reason} WHERE id = ${id} AND revoked_at IS NULL`,
    )
    return result.rowsAffected > 0
  }

  /**
   * Revoke every active grant of a client. Returns how many were revoked.
   *
   * @example
   * await grants.revokeForClient(clientId, 'client_revoked', now)
   */
  async revokeForClient(clientId: string, reason: RevokeReason, now: number): Promise<number> {
    const result = await this.#db.run(
      'oauth-server: revoke the grants of a client',
      sql`UPDATE ${sql.id(G)} SET revoked_at = ${now}, revoked_reason = ${reason} WHERE client_id = ${clientId} AND revoked_at IS NULL`,
    )
    return result.rowsAffected
  }

  /**
   * Record that the grant was used, at most once a minute.
   *
   * @example
   * await grants.touch(gid, now)
   */
  async touch(id: string, now: number): Promise<void> {
    await this.#db.run(
      'oauth-server: record grant use',
      sql`UPDATE ${sql.id(G)} SET last_used_at = ${now} WHERE id = ${id} AND (last_used_at IS NULL OR last_used_at < ${now - 60_000})`,
    )
  }

  /**
   * Put a token id on the denylist until `expiresAt` (idempotent).
   *
   * @example
   * await grants.denyToken(claims.jti, claims.exp * 1000)
   */
  async denyToken(jti: string, expiresAt: number): Promise<void> {
    const [row] = await this.#db.rows(
      'oauth-server: check the token denylist',
      sql`SELECT jti FROM ${sql.id(R)} WHERE jti = ${jti}`,
    )
    if (row !== undefined) return
    try {
      await this.#db.run(
        'oauth-server: deny a token',
        sql`INSERT INTO ${sql.id(R)} (jti, expires_at) VALUES (${jti}, ${expiresAt})`,
      )
    } catch (error) {
      // A parallel revocation of the same token inserted it first: that is the outcome we wanted.
      if (!(await this.isDenied(jti))) throw error
    }
  }

  /**
   * Is this token id on the denylist?
   *
   * @example
   * if (await grants.isDenied(claims.jti)) return inactive
   */
  async isDenied(jti: string): Promise<boolean> {
    const [row] = await this.#db.rows(
      'oauth-server: check the token denylist',
      sql`SELECT jti FROM ${sql.id(R)} WHERE jti = ${jti}`,
    )
    return row !== undefined
  }

  /**
   * Delete expired denylist entries, and grants revoked or expired before `before`.
   *
   * @example
   * const counts = await grants.purge(now, now - 30 * DAY)
   */
  async purge(
    now: number,
    before: number,
  ): Promise<{ readonly denylist: number; readonly grants: number }> {
    const denylist = await this.#db.run(
      'oauth-server: purge the token denylist',
      sql`DELETE FROM ${sql.id(R)} WHERE expires_at < ${now}`,
    )
    const grants = await this.#db.run(
      'oauth-server: purge old grants',
      sql`DELETE FROM ${sql.id(G)} WHERE (revoked_at IS NOT NULL AND revoked_at < ${before}) OR (expires_at IS NOT NULL AND expires_at < ${before})`,
    )
    return { denylist: denylist.rowsAffected, grants: grants.rowsAffected }
  }
}

function missing(id: string): never {
  throw Object.assign(new Error(`The grant ${id} was not found right after it was created.`), {
    name: 'OAuthGrantMissing',
    code: 'oauth_grant_missing',
  })
}

function toGrant(row: Readonly<Record<string, unknown>>): GrantRecord {
  return {
    id: String(row['id']),
    kind: String(row['kind']),
    clientId: String(row['client_id']),
    subjectId: text(row['subject_id']),
    boundTenantId: text(row['bound_tenant_id']),
    scopes: stringList(row['scopes']),
    createdAt: millis(row['created_at']) ?? 0,
    expiresAt: millis(row['expires_at']),
    revokedAt: millis(row['revoked_at']),
  }
}
