/**
 * The one bridge from the framework's ORM to the narrow shapes this package uses.
 *
 * **Why a bridge?** `Model(table)` is typed against the app's generated `TableRegistry`, which a
 * package can't see (and must not augment). So the package calls `Model` through this one audited
 * cast and describes only the members it calls. At runtime it is the real ORM: the current app's
 * connection, casts, the schema snapshot. (Framework gap: a typed model for a package's own
 * tables, reported in NEXT.md.)
 *
 * **Why direct statements?** Single-use codes and refresh-token rotation must be **atomic
 * claims**: `UPDATE … SET used_ms = ? WHERE id = ? AND used_ms IS NULL` and checking the affected
 * row count is the only race-free way to let exactly one of two parallel requests win. The ORM has
 * no conditional bulk update, so these few statements use the framework's `sql` tag (identifiers
 * through `sql.id`, every value bound) and are marked with `unsafeRaw` and a reason.
 *
 * The package's tables are **global** (see the migration): the token endpoint has to find a
 * client before any tenant is known, so the tables carry the tenant a grant was made in as data
 * (`tenant_ref`) rather than as a row-level-security scope.
 *
 * @module
 */
import { Model, type QueryResult, type SqlFragment, unsafeRaw } from '@strutvane/framework/database'

/** A row as the ORM returns it. */
export interface ModelRow {
  readonly [column: string]: unknown
}

/**
 * The query-builder members this package uses.
 *
 * @example
 * await Clients.query().where('client_id', id).first()
 */
export interface RowQuery {
  where(column: string, value: unknown): RowQuery
  where(column: string, operator: '<' | '<=' | '>' | '>=' | '=' | '!=', value: unknown): RowQuery
  whereNull(column: string): RowQuery
  orderBy(column: string, direction: 'asc' | 'desc'): RowQuery
  limit(count: number): RowQuery
  get(): Promise<ModelRow[]>
  first(): Promise<ModelRow | undefined>
}

/**
 * The model-class members this package uses.
 *
 * @example
 * await Clients.forceCreate({ client_id: 'abc' })
 */
export interface RowModel {
  readonly table: string
  query(): RowQuery
  forceCreate(input: Readonly<Record<string, unknown>>): Promise<ModelRow>
  transaction<T>(work: () => Promise<T>): Promise<T>
  connection(): { run(statement: unknown, options?: Readonly<Record<string, unknown>>): Promise<QueryResult> }
}

type UntypedModel = (table: string, options?: Readonly<Record<string, unknown>>) => RowModel

/**
 * A model class for `table` (the real ORM `Model`), described by {@link RowModel}.
 *
 * @example
 * const Clients = rowModel('oauth_clients')
 */
export function rowModel(table: string): RowModel {
  return (Model as unknown as UntypedModel)(table)
}

/**
 * Run one direct statement on `model`'s connection, marked with `reason` (the framework's audit
 * of raw SQL).
 *
 * @example
 * const result = await runStatement(Codes, 'oauth-server: claim a code', statement)
 * if (result.rowsAffected === 0) throw replayed()
 */
export function runStatement(model: RowModel, reason: string, statement: SqlFragment): Promise<QueryResult> {
  return model.connection().run(unsafeRaw(reason, statement))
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
 * A `BIGINT` epoch-ms column (engines return `bigint`, number or text) as `number | undefined`.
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
 * A JSON list-of-strings column. Anything else reads as an empty list (fail closed: no scopes,
 * no redirect URIs, no grants).
 *
 * @example
 * stringList('["openid","email"]') // ['openid', 'email']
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
