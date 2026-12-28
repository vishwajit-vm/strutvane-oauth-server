/**
 * The package's database access: direct statements on its own platform tables, through the app's
 * connection (`DatabaseConnectionToken`).
 *
 * **Why statements and not the ORM?** The protocol needs atomic conditional writes (revoke a grant
 * only if it isn't revoked yet; claim a key transition once across servers), and checks the
 * affected row count to know who won. The ORM has no conditional bulk update, and these internal
 * tables are never models of the app. Every statement is built with the framework's `sql` tag
 * (identifiers through `sql.id`, every value bound) and marked with `unsafeRaw` and a reason, the
 * framework's audit trail for raw SQL. The tables are global (no tenant column), so no statement
 * needs a tenant.
 *
 * Column readers below normalise what each engine returns (SQLite `0/1` booleans, `BIGINT` as
 * text or `bigint`) and read anything unexpected as "nothing" (fail closed).
 *
 * @module
 */
import type { QueryResult, Row, SqlFragment } from '@strutvane/framework/database'
import { unsafeRaw } from '@strutvane/framework/database'

/** The connection members this package uses. */
export interface DbConnection {
  run(fragment: SqlFragment): Promise<QueryResult>
  transaction<T>(work: () => Promise<T>): Promise<T>
}

/**
 * Statements on the app's connection.
 *
 * @example
 * const db = new Db(() => app.make(DatabaseConnectionToken))
 * const rows = await db.rows('oauth-server: find a client', sql`SELECT … WHERE client_id = ${id}`)
 */
export class Db {
  readonly #connection: () => DbConnection

  constructor(connection: () => DbConnection) {
    this.#connection = connection
  }

  /**
   * Run a statement, marked with `reason`.
   *
   * @example
   * const { rowsAffected } = await db.run('oauth-server: revoke a grant', statement)
   */
  run(reason: string, statement: SqlFragment): Promise<QueryResult> {
    return this.#connection().run(unsafeRaw(reason, statement))
  }

  /**
   * The rows of a query.
   *
   * @example
   * const [row] = await db.rows('oauth-server: find a grant', statement)
   */
  async rows(reason: string, statement: SqlFragment): Promise<readonly Row[]> {
    return (await this.run(reason, statement)).rows
  }

  /**
   * Run `work` in one transaction (statements inside use it).
   *
   * @example
   * await db.transaction(async () => { await db.run(…); await db.run(…) })
   */
  transaction<T>(work: () => Promise<T>): Promise<T> {
    return this.#connection().transaction(work)
  }
}

/**
 * A text column as `string | undefined`.
 *
 * @example
 * text(null) // undefined
 */
export function text(value: unknown): string | undefined {
  return value === null || value === undefined ? undefined : String(value)
}

/**
 * A `BIGINT` epoch-ms column as `number | undefined`.
 *
 * @example
 * millis('1765620000000') // 1765620000000
 */
export function millis(value: unknown): number | undefined {
  if (value === null || value === undefined) return undefined
  const n = Number(value)
  return Number.isFinite(n) ? n : undefined
}

/**
 * A boolean column (SQLite returns `0`/`1`).
 *
 * @example
 * flag(1) // true
 */
export function flag(value: unknown): boolean {
  return value === true || value === 1 || value === '1' || value === 't' || value === 'true'
}

/**
 * A JSON list-of-strings column; anything else reads as an empty list (no scopes, no grants).
 *
 * @example
 * stringList('["client_credentials"]') // ['client_credentials']
 */
export function stringList(value: unknown): readonly string[] {
  let parsed: unknown = value
  if (typeof value === 'string') {
    try {
      parsed = JSON.parse(value)
    } catch {
      return []
    }
  }
  return Array.isArray(parsed) && parsed.every((item) => typeof item === 'string') ? parsed : []
}
