/**
 * `oauth_signing_keys` (RFC-0031 §6, §7): the rows, and the time rules that decide which key signs
 * and which keys verify.
 *
 * The rules are pure functions of the rows and the time, so every server reaches the same answer
 * without coordinating writes:
 *
 * - a key **signs** from its `activated_at` until its `retired_at` (if any); when several could,
 *   the most recently activated one does;
 * - a key is **published and accepted** from its creation (a `next` key is published before it
 *   signs, so verifiers' JWKS caches already hold it) until `retired_at` + the longest token
 *   lifetime + 30 s of leeway, after which nothing it signed can still be valid;
 * - the `state` column (`next`, `current`, `retired`) is what those rules said at the last write,
 *   kept for operators (`oauth:keys:list`) and refreshed by rotation and purge.
 *
 * @module
 */
import { sql } from '@strutvane/framework/database'
import { type Db, millis } from '../db.ts'

/** Clock-skew leeway accepted on `exp` and `nbf`, in milliseconds. */
export const LEEWAY_MS = 30_000

/** Key states. */
export type KeyState = 'next' | 'current' | 'retired'

/**
 * A key row (the private part still sealed).
 *
 * @example
 * const rows = await keys.list('ES256')
 */
export interface KeyRow {
  readonly kid: string
  readonly alg: string
  readonly publicJwk: string
  readonly privateJwkSealed: string
  readonly state: KeyState
  readonly createdAt: number
  readonly activatedAt: number
  readonly retiredAt: number | undefined
}

const K = 'oauth_signing_keys'

/**
 * The key that signs at `now`, if any.
 *
 * @example
 * const signing = signingKeyAt(rows, now)
 */
export function signingKeyAt<T extends Pick<KeyRow, 'activatedAt' | 'retiredAt'>>(
  rows: readonly T[],
  now: number,
): T | undefined {
  let best: T | undefined
  for (const row of rows)
    if (row.activatedAt <= now && (row.retiredAt === undefined || row.retiredAt > now))
      if (best === undefined || row.activatedAt > best.activatedAt) best = row
  return best
}

/**
 * Is the key still published and accepted at `now`?
 *
 * @example
 * rows.filter((row) => isVerifiable(row, now, maxLifetimeMs))
 */
export function isVerifiable(
  row: Pick<KeyRow, 'retiredAt'>,
  now: number,
  maxLifetimeMs: number,
): boolean {
  return row.retiredAt === undefined || row.retiredAt + maxLifetimeMs + LEEWAY_MS > now
}

/**
 * The state the time rules give a key at `now`.
 *
 * @example
 * stateAt(row, rows, now) // 'current'
 */
export function stateAt(row: KeyRow, rows: readonly KeyRow[], now: number): KeyState {
  if (row.activatedAt > now) return 'next'
  return signingKeyAt(rows, now)?.kid === row.kid ? 'current' : 'retired'
}

/**
 * Data access for signing keys.
 *
 * @example
 * const keys = new KeyStore(db)
 */
export class KeyStore {
  readonly #db: Db

  constructor(db: Db) {
    this.#db = db
  }

  /**
   * Every key of `alg`, oldest first.
   *
   * @example
   * const rows = await keys.list('ES256')
   */
  async list(alg: string): Promise<readonly KeyRow[]> {
    const rows = await this.#db.rows(
      'oauth-server: list signing keys',
      sql`SELECT * FROM ${sql.id(K)} WHERE alg = ${alg} ORDER BY activated_at, kid`,
    )
    return rows.map((row) => ({
      kid: String(row['kid']),
      alg: String(row['alg']),
      publicJwk: String(row['public_jwk']),
      privateJwkSealed: String(row['private_jwk_sealed']),
      state: (['next', 'current', 'retired'] as const).find((s) => s === row['state']) ?? 'retired',
      createdAt: millis(row['created_at']) ?? 0,
      activatedAt: millis(row['activated_at']) ?? Number.MAX_SAFE_INTEGER,
      retiredAt: millis(row['retired_at']),
    }))
  }

  /**
   * Insert a key, and retire the keys it replaces at its activation, in one transaction.
   *
   * @example
   * await keys.insert(row, { retireOthersAt: row.activatedAt })
   */
  async insert(row: KeyRow, options: { readonly retireOthersAt: number }): Promise<void> {
    await this.#db.transaction(async () => {
      await this.#db.run(
        'oauth-server: retire replaced signing keys',
        sql`UPDATE ${sql.id(K)} SET retired_at = ${options.retireOthersAt} WHERE alg = ${row.alg} AND retired_at IS NULL`,
      )
      await this.#db.run(
        'oauth-server: add a signing key',
        sql`INSERT INTO ${sql.id(K)} (kid, alg, public_jwk, private_jwk_sealed, state, created_at, activated_at) VALUES (${row.kid}, ${row.alg}, ${row.publicJwk}, ${row.privateJwkSealed}, ${row.state}, ${row.createdAt}, ${row.activatedAt})`,
      )
    })
  }

  /**
   * Delete every key of `alg` except `keep` (an emergency rotation: tokens they signed stop
   * verifying at once).
   *
   * @example
   * await keys.dropAllExcept('ES256', fresh.kid)
   */
  async dropAllExcept(alg: string, keep: string): Promise<number> {
    const result = await this.#db.run(
      'oauth-server: drop compromised signing keys',
      sql`DELETE FROM ${sql.id(K)} WHERE alg = ${alg} AND kid <> ${keep}`,
    )
    return result.rowsAffected
  }

  /**
   * Write the state the time rules give each key now (for operators).
   *
   * @example
   * await keys.refreshStates('ES256', now)
   */
  async refreshStates(alg: string, now: number): Promise<void> {
    const rows = await this.list(alg)
    for (const row of rows) {
      const state = stateAt(row, rows, now)
      if (state !== row.state)
        await this.#db.run(
          'oauth-server: refresh a signing key state',
          sql`UPDATE ${sql.id(K)} SET state = ${state} WHERE kid = ${row.kid}`,
        )
    }
  }

  /**
   * Delete keys of `alg` that no token can still need.
   *
   * @example
   * await keys.purge('ES256', now, maxLifetimeMs)
   */
  async purge(alg: string, now: number, maxLifetimeMs: number): Promise<number> {
    const result = await this.#db.run(
      'oauth-server: purge retired signing keys',
      sql`DELETE FROM ${sql.id(K)} WHERE alg = ${alg} AND retired_at IS NOT NULL AND retired_at < ${now - maxLifetimeMs - LEEWAY_MS}`,
    )
    return result.rowsAffected
  }
}
