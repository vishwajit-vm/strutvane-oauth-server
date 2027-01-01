/**
 * The `oauth:*` commands (RFC-0031 §11.3). They act as the platform operator.
 *
 * **A client secret is shown once**, and only where a person can see it: printed to an interactive
 * terminal, or written with `--secret-file`. Printing is refused when stdout isn't a terminal, when
 * `CI` is set, or with `--json`, so a secret never lands in a CI log or a pipe by accident.
 *
 * `--secret-file` creates the file exclusively (an existing file or a symlink is refused), with
 * mode 0600 (Windows doesn't enforce it: the command says so), and refuses a path inside a git
 * working tree unless git ignores it.
 *
 * Destructive commands use the framework's production guard (`--force --i-understand` outside
 * local environments): `oauth:client:revoke`, and `oauth:keys:rotate --emergency`.
 *
 * **Refusals are not crashes.** Every command runs through {@link asCliFailure}: an `OAuthError`
 * caused by what the operator typed (a bad flag, a tenant client with `--role`) leaves as the
 * framework's `CliError` with exit code 2, and a configuration problem with exit code 3, with the
 * fix in the message. Thrown as they were, the CLI showed them as "Unexpected error … report the
 * bug" (strutvane-oauth-server#23).
 *
 * @module
 */
import { constants } from 'node:fs'
import { type FileHandle, lstat, open, unlink } from 'node:fs/promises'
import { dirname, join, resolve } from 'node:path'
import type { AnyCommand, CommandContext, ExitCode } from '@strutvane/framework/console'
import { CliError, defineCommand, EXIT } from '@strutvane/framework/console'
import { OAuthError, type OAuthReason, REASONS } from './errors.ts'
import type { OAuthServer } from './tokens.ts'

type Runner = <T>(work: () => Promise<T>) => Promise<T>

/** The purge's age for revoked or expired rows (kept 30 days for the audit trail). */
export const PURGE_AFTER_MS: number = 30 * 86_400_000

const ISO = (ms: number | undefined): string =>
  ms === undefined ? '-' : new Date(ms).toISOString()

/**
 * The commands, over the OAuth service.
 *
 * @example
 * for (const command of oauthCommands(() => app.make(OAuthServerToken), (work) => app.run(work))) app.addCommand(command)
 */
export function oauthCommands(service: () => OAuthServer, run: Runner): readonly AnyCommand[] {
  return definitions(service, run).map(withCliFailures)
}

/** The command definitions, before {@link withCliFailures}. */
function definitions(service: () => OAuthServer, run: Runner): readonly AnyCommand[] {
  return [
    defineCommand({
      name: 'oauth:client:create',
      description: 'Create an OAuth client (client credentials)',
      details:
        'Creates a confidential client that gets tokens with the client credentials grant. Prints the client id, and the secret once (to an interactive terminal, or into --secret-file). Scopes come from config/oauth-server.ts; roles decide what the client may do, and scopes cap it.',
      args: {
        name: { required: true, description: 'A name people recognise, such as "Billing sync"' },
      },
      flags: {
        grant: {
          type: 'string',
          multiple: true,
          choices: ['client_credentials'],
          description: 'Grant type (this release: client_credentials)',
        },
        scope: {
          type: 'string',
          multiple: true,
          description: 'A scope from config/oauth-server.ts (repeatable)',
        },
        role: {
          type: 'string',
          multiple: true,
          description: 'A role the client acts with (repeatable)',
        },
        tenant: {
          type: 'string',
          description: 'The tenant that owns the client (none: a platform client)',
        },
        introspect: {
          type: 'boolean',
          default: false,
          description: 'Allow the client to call the introspection endpoint',
        },
        'secret-days': {
          type: 'string',
          valueName: '<days>',
          description: 'Make the secret expire after this many days',
        },
        'secret-file': {
          type: 'string',
          valueName: '<path>',
          description: 'Write the secret to this new file instead of printing it',
        },
      },
      examples: [
        'node strut oauth:client:create "Billing sync" --scope invoices:read --role billing',
        'node strut oauth:client:create "Gateway" --introspect --secret-file .secrets/gateway.txt',
      ],
      async run(ctx) {
        const { target, result } = await withSecretTarget(ctx, ctx.flags['secret-file'], () =>
          run(() =>
            service().clients.create({
              name: ctx.args.name,
              scopes: ctx.flags.scope,
              roles: ctx.flags.role,
              introspect: ctx.flags.introspect,
              ownerTenantId: ctx.flags.tenant,
              createdBy: 'cli',
              secretDays: wholeNumber(ctx.flags['secret-days'], 'secret-days'),
            }),
          ),
        )
        const { client, secret } = result
        ctx.out.success(`Created client ${client.clientId} (${client.name}).`)
        try {
          await deliverSecret(ctx, secret, target)
        } catch (error) {
          // Nobody has the secret: a client without one is useless, so take it back.
          await run(() => service().clients.revoke(client.clientId))
          throw error
        }
        return {
          data: {
            client_id: client.clientId,
            name: client.name,
            scopes: client.scopes,
            roles: client.roles,
          },
        }
      },
    }),
    defineCommand({
      name: 'oauth:client:list',
      description: 'List OAuth clients (never secrets)',
      examples: ['node strut oauth:client:list', 'node strut oauth:client:list --json'],
      async run(ctx) {
        const clients = await run(() => service().clients.list())
        ctx.out.table(
          ['Client id', 'Name', 'Tenant', 'Grants', 'Scopes', 'Created', 'Last used', 'Revoked'],
          clients.map((c) => [
            c.clientId,
            c.name,
            c.ownerTenantId ?? '(platform)',
            c.grantTypes.join(' '),
            c.scopes.join(' '),
            ISO(c.createdAt),
            ISO(c.lastUsedAt),
            ISO(c.revokedAt),
          ]),
        )
        return {
          data: clients.map((c) => ({
            client_id: c.clientId,
            name: c.name,
            type: c.type,
            tenant: c.ownerTenantId ?? null,
            grant_types: c.grantTypes,
            scopes: c.scopes,
            roles: c.roles,
            introspect: c.introspect,
            created_at: ISO(c.createdAt),
            last_used_at: c.lastUsedAt === undefined ? null : ISO(c.lastUsedAt),
            revoked_at: c.revokedAt === undefined ? null : ISO(c.revokedAt),
          })),
        }
      },
    }),
    defineCommand({
      name: 'oauth:client:secret',
      description: "Rotate an OAuth client's secret",
      details:
        'Adds a new secret and keeps the previous one working for --keep-old hours (default 24; 0 ends it at once), so the client can switch without downtime. The new secret is shown once.',
      args: { client: { required: true, description: 'The client id (svc_…)' } },
      flags: {
        'keep-old': {
          type: 'string',
          valueName: '<hours>',
          description: 'Hours the previous secret keeps working (default 24)',
        },
        'secret-days': {
          type: 'string',
          valueName: '<days>',
          description: 'Make the new secret expire after this many days',
        },
        'secret-file': {
          type: 'string',
          valueName: '<path>',
          description: 'Write the secret to this new file instead of printing it',
        },
      },
      examples: ['node strut oauth:client:secret svc_… --keep-old 2'],
      async run(ctx) {
        const keepOldHours = wholeNumber(ctx.flags['keep-old'], 'keep-old')
        const secretDays = wholeNumber(ctx.flags['secret-days'], 'secret-days')
        const { target, result: secret } = await withSecretTarget(
          ctx,
          ctx.flags['secret-file'],
          () =>
            run(() =>
              service().clients.rotateSecret(ctx.args.client, {
                ...(keepOldHours === undefined ? {} : { keepOldHours }),
                secretDays,
              }),
            ),
        )
        ctx.out.success(`Rotated the secret of ${ctx.args.client}.`)
        await deliverSecret(ctx, secret, target)
        return { data: { client_id: ctx.args.client } }
      },
    }),
    defineCommand({
      name: 'oauth:client:revoke',
      description: 'Revoke an OAuth client and every token it holds',
      details:
        'The client can no longer authenticate, and every token it was issued stops working (within 30 seconds on other servers).',
      args: { client: { required: true, description: 'The client id (svc_…)' } },
      destructive: true,
      examples: ['node strut oauth:client:revoke svc_…'],
      async run(ctx) {
        const revoked = await run(() => service().clients.revoke(ctx.args.client))
        if (revoked) ctx.out.success(`Revoked ${ctx.args.client} and its tokens.`)
        else ctx.out.info(`${ctx.args.client} was already revoked.`)
        return { data: { client_id: ctx.args.client, revoked } }
      },
    }),
    defineCommand({
      name: 'oauth:keys:rotate',
      description: 'Rotate the token signing key',
      details:
        'Publishes a new key now and signs with it after keys.prepublishHours (the first key signs at once). --emergency (a suspected leak) signs with the new key at once and deletes every other key, so tokens they signed stop working immediately. --if-due rotates only when the current key is older than keys.rotationDays (what the schedule runs).',
      flags: {
        emergency: {
          type: 'boolean',
          default: false,
          description: 'Replace every key at once (tokens signed by them stop working)',
        },
        'if-due': {
          type: 'boolean',
          default: false,
          description: 'Only when there is no key or the current one is due',
        },
      },
      examples: [
        'node strut oauth:keys:rotate',
        'node strut oauth:keys:rotate --emergency --force --i-understand',
      ],
      async run(ctx) {
        if (ctx.flags.emergency) ctx.guardDestructive()
        const result = await run(() =>
          service().keys.rotate({ emergency: ctx.flags.emergency, ifDue: ctx.flags['if-due'] }),
        )
        if (result.outcome === 'skipped')
          ctx.out.info(
            'No rotation needed: a newer key is already waiting, or the current one is not due.',
          )
        else if (ctx.flags.emergency)
          ctx.out.success(
            `Emergency rotation done: ${result.kid ?? ''} signs now; ${result.dropped} old key(s) deleted.`,
          )
        else
          ctx.out.success(
            `Published key ${result.kid ?? ''}; it signs from ${ISO(result.activatesAt)}.`,
          )
        return {
          data: {
            outcome: result.outcome,
            kid: result.kid ?? null,
            activates_at: result.activatesAt === undefined ? null : ISO(result.activatesAt),
            dropped: result.dropped,
          },
        }
      },
    }),
    defineCommand({
      name: 'oauth:keys:list',
      description: 'List the token signing keys (never key material)',
      examples: ['node strut oauth:keys:list'],
      async run(ctx) {
        const keys = await run(() => service().keys.list())
        ctx.out.table(
          ['Key id', 'Algorithm', 'State', 'Created', 'Signs from', 'Retired'],
          keys.map((k) => [
            k.kid,
            k.alg,
            k.state,
            ISO(k.createdAt),
            ISO(k.activatedAt),
            ISO(k.retiredAt),
          ]),
        )
        if (keys.length === 0)
          ctx.out.warn('There is no signing key: run node strut oauth:keys:rotate.')
        return {
          data: keys.map((k) => ({
            kid: k.kid,
            alg: k.alg,
            state: k.state,
            created_at: ISO(k.createdAt),
            activated_at: ISO(k.activatedAt),
            retired_at: k.retiredAt === undefined ? null : ISO(k.retiredAt),
          })),
        }
      },
    }),
    defineCommand({
      name: 'oauth:purge',
      description: 'Delete expired OAuth data',
      details:
        'Deletes denylist entries of expired tokens, grants and secrets revoked or expired more than 30 days ago, and signing keys no token can still need. Idempotent; scheduled hourly.',
      examples: ['node strut oauth:purge'],
      async run(ctx) {
        const counts = await run(() => service().purge(PURGE_AFTER_MS))
        ctx.out.success(
          `Purged ${counts.denylist} denylist entries, ${counts.grants} grants, ${counts.secrets} secrets and ${counts.keys} keys.`,
        )
        return { data: counts }
      },
    }),
  ]
}

/** Refuse to print a secret where no person would see it (see the module docs). */
function refusePrinting(ctx: CommandContext): void {
  const ci = ctx.services.env['CI']
  if (ctx.out.json || !ctx.services.isTTY || (ci !== undefined && ci !== '' && ci !== 'false'))
    throw new OAuthError('oauth_invalid_parameter', {
      params: { name: 'secret-file' },
      message:
        'The secret would be printed where no person sees it (not a terminal, CI is set, or --json): pass --secret-file <path> to write it to a new file instead.',
    })
}

/**
 * Where a new secret goes: printed to the terminal, or a file opened **before** anything changes
 * in the database, so a refused path (missing folder, existing file, tracked by git) never leaves
 * a secret nobody received.
 */
interface SecretTarget {
  readonly file: string | undefined
  readonly handle: FileHandle | undefined
}

/**
 * Check where the secret will go, before the database changes: refuses printing where it would
 * leak (CI, a non-TTY, `--json`), and creates the `--secret-file` as a new 0600 file.
 */
async function prepareSecret(ctx: CommandContext, file: string | undefined): Promise<SecretTarget> {
  if (file === undefined) {
    refusePrinting(ctx)
    return { file, handle: undefined }
  }
  const path = resolve(ctx.cwd, file)
  await refuseTrackedPath(ctx, path)
  // wx: fails if anything exists there (a file or a symlink), so nothing is overwritten or
  // followed. O_NOFOLLOW where the platform has it, for the same reason.
  const flags =
    constants.O_WRONLY | constants.O_CREAT | constants.O_EXCL | (constants.O_NOFOLLOW ?? 0)
  const handle = await open(path, flags, 0o600).catch((error: unknown) => {
    throw new OAuthError('oauth_invalid_parameter', {
      params: { name: 'secret-file' },
      message: `Could not create ${file} as a new file (it may already exist): choose a new path.`,
      cause: error,
    })
  })
  return { file, handle }
}

/** The service call failed: remove the empty file prepared for the secret. */
async function abandonSecret(ctx: CommandContext, target: SecretTarget): Promise<void> {
  if (target.handle === undefined || target.file === undefined) return
  await target.handle.close()
  await unlink(resolve(ctx.cwd, target.file)).catch(() => undefined)
}

/**
 * Run the database change only once the secret's destination is ready, and clean up that
 * destination if the change fails.
 */
async function withSecretTarget<T>(
  ctx: CommandContext,
  file: string | undefined,
  change: () => Promise<T>,
): Promise<{ readonly target: SecretTarget; readonly result: T }> {
  const target = await prepareSecret(ctx, file)
  try {
    return { target, result: await change() }
  } catch (error) {
    await abandonSecret(ctx, target)
    throw error
  }
}

/** Show the secret once, or write it to the prepared file. */
async function deliverSecret(
  ctx: CommandContext,
  secret: string,
  target: SecretTarget,
): Promise<void> {
  if (target.handle === undefined || target.file === undefined) {
    ctx.out.line('')
    ctx.out.line(`  Client secret: ${secret}`)
    ctx.out.line('')
    ctx.out.warn(
      'This secret is shown once. Store it in your secret manager now; it cannot be shown again.',
    )
    return
  }
  try {
    await target.handle.writeFile(`${secret}\n`, 'utf8')
  } finally {
    await target.handle.close()
  }
  ctx.out.success(`Wrote the client secret to ${target.file} (mode 0600).`)
  if (ctx.services.platform === 'win32')
    ctx.out.warn('Windows does not enforce file mode 0600: restrict access to the file yourself.')
}

/** A path inside a git working tree must be ignored by git, so the secret is never committed. */
/** Is there a `.git` entry in `directory` or any folder above it? */
async function hasGitFolderAbove(directory: string): Promise<boolean> {
  let current = directory
  for (;;) {
    if ((await lstat(join(current, '.git')).catch(() => undefined)) !== undefined) return true
    const parent = dirname(current)
    if (parent === current) return false
    current = parent
  }
}

async function refuseTrackedPath(ctx: CommandContext, path: string): Promise<void> {
  const directory = dirname(path)
  const stat = await lstat(directory).catch(() => undefined)
  if (stat === undefined || !stat.isDirectory())
    throw new OAuthError('oauth_invalid_parameter', {
      params: { name: 'secret-file' },
      message: `The folder of ${path} does not exist (or is a link): create it first.`,
    })
  const inside = await ctx.services
    .spawn('git', ['rev-parse', '--is-inside-work-tree'], { cwd: directory })
    .catch(() => undefined)
  if (inside === undefined || inside.code !== 0) {
    // Only git's own "not a git repository" answer means outside a repository. Anything else
    // (git missing, "dubious ownership", a crash) can't tell, so refuse unless no .git folder is
    // found above: writing a secret into a repository unchecked is the failure to avoid.
    const notRepository = inside !== undefined && /not a git repository/i.test(inside.stderr)
    if (notRepository || !(await hasGitFolderAbove(directory))) return
    throw new OAuthError('oauth_invalid_parameter', {
      params: { name: 'secret-file' },
      message: `Could not ask git whether ${path} is ignored, and it looks like it is inside a repository: fix git (is it installed? "safe.directory"?) or write the secret outside the repository.`,
    })
  }
  if (inside.stdout.trim() !== 'true') return
  const ignored = await ctx.services.spawn('git', ['check-ignore', '-q', '--', path], {
    cwd: directory,
  })
  if (ignored.code !== 0)
    throw new OAuthError('oauth_invalid_parameter', {
      params: { name: 'secret-file' },
      message: `${path} is inside a git working tree and not ignored by git: add it to .gitignore, or write the secret outside the repository.`,
    })
}

function wholeNumber(value: string | undefined, name: string): number | undefined {
  if (value === undefined) return undefined
  if (!/^\d{1,5}$/.test(value))
    throw new OAuthError('oauth_invalid_parameter', {
      params: { name },
      message: `--${name} must be a whole number.`,
    })
  return Number(value)
}

/** Configuration problems: the fix is in the app's files or keys, not in the command line. */
const CONFIG_REASONS: ReadonlySet<OAuthReason> = new Set<OAuthReason>([
  'oauth_invalid_config',
  'oauth_invalid_scope_map',
  'oauth_signing_key_missing',
  'oauth_signing_key_invalid',
])

/**
 * The exit code for a refusal, or `undefined` for a real failure (a server error, the database
 * unavailable), which keeps its "unexpected" treatment.
 */
function exitCodeFor(reason: OAuthReason): ExitCode | undefined {
  if (CONFIG_REASONS.has(reason)) return EXIT.VALIDATION
  return REASONS[reason].status < 500 ? EXIT.USAGE : undefined
}

/**
 * `error` as the framework's `CliError` when it is an expected refusal: the message (the
 * developer-facing one, which names the flag and the fix) is printed as it is, with exit code 2
 * (usage) or 3 (configuration). Anything else is returned unchanged.
 *
 * @example
 * asCliFailure(new OAuthError('oauth_invalid_parameter', { message: '--x must be a whole number.' })) // CliError, exit 2
 */
export function asCliFailure(error: unknown): unknown {
  if (!(error instanceof OAuthError)) return error
  const exitCode = exitCodeFor(error.reason)
  if (exitCode === undefined) return error
  return new CliError(error.reason, {
    exitCode,
    // The CLI prints `detail` for a code its catalog doesn't know (ours aren't in it): the
    // developer-facing message, which names the flag or file and the fix.
    params: { ...error.params, detail: error.message },
    cause: error,
  })
}

/** `command` with its refusals turned into CLI failures (see {@link asCliFailure}). */
function withCliFailures(command: AnyCommand): AnyCommand {
  return {
    ...command,
    async run(ctx) {
      try {
        return await command.run(ctx)
      } catch (error) {
        throw asCliFailure(error)
      }
    },
  }
}
