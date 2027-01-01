/**
 * `node strut` finds the `oauth:*` commands (package.json `strutvane.commands`, acceptance A-14):
 * the framework's own CLI lists and parses them from an app's `node_modules`, and each one boots
 * the app and runs the command the provider registered.
 */
import { mkdirSync, readFileSync, writeFileSync } from 'node:fs'
import { dirname, join } from 'node:path'
import { Application } from '@strutvane/framework'
import { BUILTIN_COMMANDS, type CommandContext, runCli } from '@strutvane/framework/console'
import { describe, expect, it } from 'vitest'
import cliDefault, { oauthCliCommands } from '../src/cli.ts'
import { APP_KEY, oauthApp, tempDir } from './helpers/app.ts'

const REPO = new URL('..', import.meta.url)
const PACKAGE_JSON = readFileSync(new URL('package.json', REPO), 'utf8')
const NAMES = [
  'oauth:client:create',
  'oauth:client:list',
  'oauth:client:secret',
  'oauth:client:revoke',
  'oauth:keys:rotate',
  'oauth:keys:list',
  'oauth:purge',
]

/** The `strutvane.commands` path package.json declares. */
function declaredCommands(): string {
  const manifest: unknown = JSON.parse(PACKAGE_JSON)
  const block =
    typeof manifest === 'object' && manifest !== null && 'strutvane' in manifest
      ? manifest.strutvane
      : undefined
  const path =
    typeof block === 'object' && block !== null && 'commands' in block ? block.commands : undefined
  if (typeof path !== 'string') throw new Error('package.json declares no strutvane.commands')
  return path
}

/**
 * An app with this package installed: the real package.json, and at its declared commands path a
 * module that re-exports `src/cli.ts` (the build of that file is what ships there).
 */
function appWithPackage(): string {
  const root = tempDir('oauth-cli-')
  writeFileSync(join(root, 'strutvane.config.ts'), 'export default {}\n')
  writeFileSync(
    join(root, 'package.json'),
    JSON.stringify({
      name: 'shop',
      private: true,
      dependencies: { '@strutvane/oauth-server': '0.1.1' },
    }),
  )
  const installed = join(root, 'node_modules', '@strutvane', 'oauth-server')
  const entry = join(installed, declaredCommands())
  mkdirSync(dirname(entry), { recursive: true })
  writeFileSync(join(installed, 'package.json'), PACKAGE_JSON)
  writeFileSync(
    entry,
    `export { default } from ${JSON.stringify(new URL('src/cli.ts', REPO).href)}\n`,
  )
  return root
}

async function cli(
  root: string,
  argv: readonly string[],
): Promise<{ code: number; out: string; err: string }> {
  let out = ''
  let err = ''
  const code = await runCli({
    argv,
    cwd: root,
    builtins: BUILTIN_COMMANDS,
    streams: {
      stdout: (text) => {
        out += text
      },
      stderr: (text) => {
        err += text
      },
    },
  })
  return { code, out, err }
}

/** The parts of a command context `oauth:keys:list` uses. */
function context(root: string): { ctx: CommandContext; rows: string[][] } {
  const rows: string[][] = []
  const ctx = {
    args: {},
    flags: {},
    requireProject: () => ({ root, packageJson: {} }),
    out: {
      json: false,
      line: () => undefined,
      info: () => undefined,
      warn: () => undefined,
      success: () => undefined,
      table: (_headers: string[], body: string[][]) => {
        rows.push(...body)
      },
    },
  }
  return { ctx: ctx as unknown as CommandContext, rows }
}

/** A bare project folder (no package commands in node_modules), outside any git repository. */
function bareProject(): string {
  const root = tempDir('oauth-cli-usage-')
  writeFileSync(join(root, 'strutvane.config.ts'), 'export default {}\n')
  writeFileSync(join(root, 'package.json'), JSON.stringify({ name: 'shop', private: true }))
  return root
}

describe('node strut oauth:* refusals (#23)', () => {
  it('prints a refused flag as a usage error (exit 2) with the fix, never "report the bug"', async () => {
    const fx = await oauthApp({ tenancy: true })
    const root = bareProject()
    const builtins = [...BUILTIN_COMMANDS, ...oauthCliCommands({ load: async () => fx.app })]
    const run = async (argv: readonly string[]) => {
      let err = ''
      const code = await runCli({
        argv,
        cwd: root,
        builtins,
        streams: { stdout: () => undefined, stderr: (text) => (err += text) },
      })
      return { code, err }
    }
    const secret = ['--secret-file', 'secret.txt']
    for (const [argv, fix] of [
      // The README's shape with a tenant: tenant clients take no roles in this release.
      [
        [
          'oauth:client:create',
          'lab',
          '--tenant',
          'team-a',
          '--role',
          'lab',
          '--scope',
          'invoices:read',
          ...secret,
        ],
        /A tenant client can't have roles in this release: drop --role/,
      ],
      [
        ['oauth:client:create', 'lab', '--secret-days', 'soon', ...secret],
        /--secret-days must be a whole number/,
      ],
      [['oauth:client:create', 'lab', '--scope', 'nope', ...secret], /scope/],
      [['oauth:client:revoke', 'no-such-client', '--force', '--i-understand'], /.+/],
    ] as const) {
      const { code, err } = await run(argv)
      expect({ argv, code }).toEqual({ argv, code: 2 })
      expect(err).toMatch(fix)
      expect(err).not.toMatch(/Unexpected error|report the bug/)
    }
    // Nothing was created, and no secret file was left behind.
    expect(await fx.inApp(() => fx.server().clients.list())).toEqual([])
  })

  it('prints a missing provider as a configuration error (exit 3) with the fix', async () => {
    const basePath = tempDir('oauth-cli-bare-')
    mkdirSync(join(basePath, 'storage', 'logs'), { recursive: true })
    const app = Application.configure({ basePath, env: { APP_ENV: 'testing', APP_KEY } }).create()
    let err = ''
    const code = await runCli({
      argv: ['oauth:purge'],
      cwd: bareProject(),
      builtins: [...BUILTIN_COMMANDS, ...oauthCliCommands({ load: async () => app })],
      streams: { stdout: () => undefined, stderr: (text) => (err += text) },
    })
    expect(code).toBe(3)
    expect(err).toMatch(/add OAuthServerServiceProvider to bootstrap\/providers.ts/)
    expect(err).not.toMatch(/report the bug/)
  })
})

describe('node strut oauth:*', () => {
  it('ships the CLI module where package.json says, with every provider command', () => {
    expect(declaredCommands()).toBe('./dist/cli.mjs')
    expect(readFileSync(new URL('tsdown.config.ts', REPO), 'utf8')).toContain("cli: 'src/cli.ts'")
    expect(cliDefault.map((command) => command.name)).toEqual(NAMES)
  })

  it('is listed by the framework CLI from the app’s node_modules, with no load problem', async () => {
    const root = appWithPackage()
    const help = await cli(root, ['help'])
    expect(help.code).toBe(0)
    for (const name of NAMES) expect(help.out).toContain(name)
    expect(help.err).not.toContain('@strutvane/oauth-server')
    const one = await cli(root, ['oauth:keys:rotate', '--help'])
    expect(one.code).toBe(0)
    expect(one.out).toContain('--emergency')
  })

  it('runs the command the provider registered, in the booted app', async () => {
    const fx = await oauthApp()
    const list = oauthCliCommands({ load: async () => fx.app }).find(
      (command) => command.name === 'oauth:keys:list',
    )
    const { ctx, rows } = context(tempDir('oauth-cli-run-'))
    const outcome = await list?.run(ctx)
    expect(rows).toHaveLength(1)
    expect(outcome?.data).toEqual([expect.objectContaining({ alg: 'ES256', state: 'current' })])
    // An app it did not boot is left running.
    expect(fx.app.state).toBe('booted')
  })

  it('boots an app it loads, shuts it down afterwards, and says when the provider is missing', async () => {
    const basePath = tempDir('oauth-cli-bare-')
    mkdirSync(join(basePath, 'storage', 'logs'), { recursive: true })
    const app = Application.configure({ basePath, env: { APP_ENV: 'testing', APP_KEY } }).create()
    const purge = oauthCliCommands({ load: async () => app }).find(
      (command) => command.name === 'oauth:purge',
    )
    await expect(purge?.run(context(basePath).ctx)).rejects.toThrow(/OAuthServerServiceProvider/)
    expect(app.state).toBe('stopped')
  })
})
