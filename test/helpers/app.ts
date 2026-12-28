/**
 * Shared test setup: a real booted `Application` with the OAuth server provider, a real database
 * (SQLite through `node:sqlite`, or PGlite: real PostgreSQL in WebAssembly) migrated with the
 * installer's own migration through the framework's real sandbox and migrator, the real keyring,
 * encrypter and rate-limit store. Requests go through `app.handle`, so the hook runs exactly as in
 * an app.
 */
import { randomBytes } from 'node:crypto'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { PGlite } from '@electric-sql/pglite'
import { Application, DatabaseConnectionToken, defineConfig } from '@strutvane/framework'
import type { LogFields, Logger, LogLevel } from '@strutvane/framework/contracts'
import { type Clock, ClockToken, LoggerToken } from '@strutvane/framework/core'
import {
  Connection,
  pgliteDriver,
  registerSchema,
  replayInSandbox,
  runMigrations,
  sql,
  sqliteDriver,
  unsafeRaw,
} from '@strutvane/framework/database'
import { afterEach } from 'vitest'
import { MIGRATION_FILE_NAME, migrationSource } from '../../src/install/stubs.ts'
import { OAuthServerServiceProvider } from '../../src/provider.ts'
import { type OAuthServer, OAuthServerToken } from '../../src/tokens.ts'

/** A generated 32-byte key (never a fixed test value). */
export const APP_KEY: string = `base64:${randomBytes(32).toString('base64')}`

/** The issuer in these tests. */
export const ISSUER = 'http://localhost'

/** One minute, one hour, one day in milliseconds. */
export const MINUTE = 60_000
export const HOUR = 3_600_000
export const DAY = 86_400_000

/** A tenant id. */
export const TENANT_A = '01937e2a-0000-7000-8000-00000000000a'

/** The scope map most suites use. */
export const SCOPES: Readonly<Record<string, Readonly<Record<string, unknown>>>> = {
  'invoices:read': {
    permissions: ['invoice.viewAny', 'invoice.view'],
    description: 'Read invoices',
  },
  'invoices:write': {
    permissions: ['invoice.create', 'invoice.update'],
    description: 'Change invoices',
  },
  'reports:read': { permissions: ['report.view'], description: 'Read reports', platform: true },
  'admin:users': {
    permissions: ['user.viewAny'],
    description: 'Operators only',
    operatorOnly: true,
  },
}

/** A logger that keeps every entry. */
export class MemoryLogger implements Logger {
  readonly entries: { level: LogLevel; message: string; fields: LogFields | undefined }[] = []
  trace(message: string, fields?: LogFields): void {
    this.entries.push({ level: 'trace', message, fields })
  }
  debug(message: string, fields?: LogFields): void {
    this.entries.push({ level: 'debug', message, fields })
  }
  info(message: string, fields?: LogFields): void {
    this.entries.push({ level: 'info', message, fields })
  }
  warn(message: string, fields?: LogFields): void {
    this.entries.push({ level: 'warn', message, fields })
  }
  error(message: string, fields?: LogFields): void {
    this.entries.push({ level: 'error', message, fields })
  }
  fatal(message: string, fields?: LogFields): void {
    this.entries.push({ level: 'fatal', message, fields })
  }
  child(): Logger {
    return this
  }
  isLevelEnabled(): boolean {
    return true
  }
  async flush(): Promise<void> {}
  /** Messages at one level. */
  messages(level: LogLevel): string[] {
    return this.entries.filter((e) => e.level === level).map((e) => e.message)
  }
  /** Everything logged, as one string (to prove a secret never appears). */
  dump(): string {
    return JSON.stringify(this.entries)
  }
}

/** A clock that only moves when told to. */
export class StepClock implements Clock {
  #now: number
  constructor(start: number = Date.UTC(2026, 11, 28, 10, 0, 0)) {
    this.#now = start
  }
  now(): number {
    return this.#now
  }
  advance(ms: number): void {
    this.#now += ms
  }
}

const temps: string[] = []
const cleanups: (() => Promise<void>)[] = []

/** A fresh temp folder, removed after the test. */
export function tempDir(prefix = 'oauth-'): string {
  const dir = mkdtempSync(join(tmpdir(), prefix))
  temps.push(dir)
  return dir
}

afterEach(async () => {
  for (const cleanup of cleanups.splice(0).reverse()) await cleanup().catch(() => undefined)
  for (const dir of temps.splice(0)) rmSync(dir, { recursive: true, force: true })
})

type Replay = Awaited<ReturnType<typeof replayInSandbox>>
let replay: Promise<Replay> | undefined

/** The installer's migration, replayed once per run. */
function replayed(): Promise<Replay> {
  replay ??= (async () => {
    const dir = mkdtempSync(join(tmpdir(), 'oauth-migrations-'))
    writeFileSync(join(dir, MIGRATION_FILE_NAME), migrationSource())
    try {
      return await replayInSandbox(dir)
    } finally {
      rmSync(dir, { recursive: true, force: true })
    }
  })()
  return replay
}

/** Database engines the suites run on. */
export type EngineName = 'sqlite' | 'pglite'

/** Options for {@link oauthApp}. */
export interface OAuthAppOptions {
  readonly engine?: EngineName
  /** `config/oauth-server.ts`; default `{ scopes: SCOPES }`. `null` for no config file. */
  readonly settings?: Readonly<Record<string, unknown>> | null
  readonly tenancy?: boolean
  readonly appUrl?: string
  readonly environment?: string
  /** Make the first signing key after boot (default `true`). */
  readonly key?: boolean
}

/** A form request's options. */
export interface PostInit {
  readonly basic?: readonly [string, string]
  readonly headers?: Readonly<Record<string, string>>
  /** A raw body instead of the form. */
  readonly raw?: string
}

/** What {@link oauthApp} returns. */
export interface OAuthApp {
  readonly app: Application
  readonly logger: MemoryLogger
  readonly clock: StepClock
  readonly connection: Connection
  server(): OAuthServer
  /** POST a form to `path` (`application/x-www-form-urlencoded`). */
  post(path: string, form: Readonly<Record<string, string>>, init?: PostInit): Promise<Response>
  /** Any request. */
  request(method: string, path: string, init?: RequestInit): Promise<Response>
  /** Create a client and return its credentials. */
  client(
    options?: Partial<Parameters<OAuthServer['clients']['create']>[0]>,
  ): Promise<{ id: string; secret: string }>
  /** A token through the client credentials grant. */
  token(client: { id: string; secret: string }, scope?: string): Promise<string>
  /** Every row of a table. */
  rows(table: string): Promise<Record<string, unknown>[]>
  /** Run `work` inside the app. */
  inApp<T>(work: () => Promise<T>): Promise<T>
}

/** A real Application with the OAuth server provider, booted. */
export async function oauthApp(options: OAuthAppOptions = {}): Promise<OAuthApp> {
  const engine = options.engine ?? 'sqlite'
  const basePath = tempDir('oauth-app-')
  for (const dir of [
    ['storage', 'framework'],
    ['storage', 'logs'],
  ])
    mkdirSync(join(basePath, ...dir), { recursive: true })
  const migrations = await replayed()
  const connection =
    engine === 'sqlite'
      ? new Connection(sqliteDriver(':memory:'))
      : new Connection(pgliteDriver(await PGlite.create()))
  cleanups.push(() => connection.close())
  await runMigrations(connection, migrations)
  registerSchema({
    version: 1,
    tables: Object.fromEntries(migrations.state.tables.map((t) => [t.name, t])),
  })
  const settings = options.settings === undefined ? { scopes: SCOPES } : options.settings
  const appUrl = options.appUrl ?? ISSUER
  const environment = options.environment ?? 'testing'
  const app = Application.configure({
    basePath,
    env: { APP_ENV: environment, APP_KEY, APP_URL: appUrl },
  })
    .withConfig({
      app: defineConfig(() => ({
        name: 'oauth',
        env: environment,
        debug: false,
        url: appUrl,
        key: APP_KEY,
      })),
      tenancy: defineConfig(() => ({ enabled: options.tenancy ?? false, column: 'tenant_id' })),
      ...(settings === null ? {} : { oauthServer: defineConfig(() => settings) }),
    })
    .withProviders([OAuthServerServiceProvider])
    .create()
  const logger = new MemoryLogger()
  const clock = new StepClock()
  app.container.value(LoggerToken, logger)
  app.container.value(ClockToken, clock)
  app.container.value(DatabaseConnectionToken, connection)
  await app.boot()
  cleanups.push(() => app.shutdown().then(() => undefined))
  const inApp = <T>(work: () => Promise<T>): Promise<T> => app.run(work)
  const server = (): OAuthServer => app.make(OAuthServerToken)
  if (options.key !== false) await inApp(() => server().keys.rotate())
  const request: OAuthApp['request'] = (method, path, init = {}) =>
    app.handle(new Request(`http://localhost${path}`, { method, ...init }))
  const post: OAuthApp['post'] = (path, form, init = {}) => {
    const headers: Record<string, string> = {
      'content-type': 'application/x-www-form-urlencoded',
      ...init.headers,
    }
    if (init.basic !== undefined)
      headers['authorization'] =
        `Basic ${Buffer.from(`${encodeURIComponent(init.basic[0])}:${encodeURIComponent(init.basic[1])}`).toString('base64')}`
    return request('POST', path, {
      headers,
      body: init.raw ?? new URLSearchParams(form).toString(),
    })
  }
  return {
    app,
    logger,
    clock,
    connection,
    server,
    post,
    request,
    async client(input = {}) {
      const { client, secret } = await inApp(() =>
        server().clients.create({
          name: 'Billing sync',
          scopes: ['invoices:read', 'invoices:write'],
          roles: ['billing'],
          introspect: false,
          ownerTenantId: undefined,
          createdBy: 'test',
          ...input,
        }),
      )
      return { id: client.clientId, secret }
    },
    async token(client, scope) {
      const response = await post(
        '/oauth/token',
        { grant_type: 'client_credentials', ...(scope === undefined ? {} : { scope }) },
        { basic: [client.id, client.secret] },
      )
      const body = (await response.json()) as { access_token?: string }
      if (response.status !== 200 || body.access_token === undefined)
        throw new Error(`token: ${response.status} ${JSON.stringify(body)}`)
      return body.access_token
    },
    async rows(table) {
      const result = await connection.run(
        unsafeRaw('test inspection', sql`SELECT * FROM ${sql.id(table)}`),
      )
      return result.rows.map((row) => ({ ...row }))
    },
    inApp,
  }
}

/** Both engines, for `describe.each`. */
export const ENGINES: readonly EngineName[] = ['sqlite', 'pglite']
