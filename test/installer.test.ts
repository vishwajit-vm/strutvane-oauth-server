/**
 * `install:oauth-server` on a skeleton-shaped app: files written once, `.env` keys without
 * secrets, the provider and config registered, idempotent, a migration that replays, and an
 * uninstall that keeps the data.
 */
import { mkdirSync, readFileSync, writeFileSync } from 'node:fs'
import { join } from 'node:path'
import { replayInSandbox } from '@strutvane/framework/database'
import { checkIdempotent, runInstaller } from '@strutvane/framework/devkit'
import { describe, expect, it } from 'vitest'
import { CONFIG_PATH, CONFIG_SOURCE, MIGRATION_PATH, TABLES } from '../src/install/stubs.ts'
import installerDefault, { installer } from '../src/installer.ts'
import { tempDir } from './helpers/app.ts'

const PROVIDERS = `// The service providers that run at boot.
import type { AnyProvider } from '@strutvane/framework'
import { AppServiceProvider } from '../app/providers/app.provider.ts'

const providers: readonly AnyProvider[] = [AppServiceProvider]

export default providers
`

const CONFIG_INDEX = `import type { ConfigFiles } from '@strutvane/framework'
import app from './app.ts'

export default { app } satisfies ConfigFiles
`

function skeleton(): string {
  const root = tempDir('oauth-install-')
  for (const dir of [
    'bootstrap',
    'config',
    join('database', 'migrations'),
    join('app', 'providers'),
  ])
    mkdirSync(join(root, dir), { recursive: true })
  writeFileSync(join(root, 'bootstrap', 'providers.ts'), PROVIDERS)
  writeFileSync(join(root, 'config', 'index.ts'), CONFIG_INDEX)
  writeFileSync(join(root, '.env'), 'APP_NAME=Shop\n')
  writeFileSync(join(root, '.env.example'), 'APP_NAME=\n')
  writeFileSync(join(root, 'package.json'), '{ "name": "shop", "private": true }\n')
  return root
}

const read = (root: string, path: string): string => readFileSync(join(root, path), 'utf8')

describe('installer', () => {
  it('installs config, migration, env keys, provider and config entry', async () => {
    expect(installerDefault).toBe(installer)
    const root = skeleton()
    const result = await runInstaller(installer, { projectRoot: root })
    expect(result.committed).toBe(true)
    // No CSRF step (#23): the framework checks CSRF only on requests with the session cookie,
    // and the old hint named a csrf.except setting config/session.ts doesn't have.
    expect(JSON.stringify(result.messages)).not.toMatch(/csrf/i)
    expect(read(root, CONFIG_PATH)).toBe(CONFIG_SOURCE)
    for (const table of TABLES) expect(read(root, MIGRATION_PATH)).toContain(`'${table}'`)
    expect(read(root, '.env')).toMatch(/^OAUTH_SERVER_ENABLED=true$/m)
    expect(read(root, '.env')).toMatch(/^OAUTH_SERVER_ACCESS_TOKEN_TTL=600$/m)
    expect(read(root, '.env.example')).toMatch(/^OAUTH_SERVER_KEY_ROTATION_DAYS=90$/m)
    expect(read(root, 'bootstrap/providers.ts')).toContain('OAuthServerServiceProvider')
    expect(read(root, 'config/index.ts')).toContain("from './oauth-server.ts'")
    const replay = await replayInSandbox(join(root, 'database', 'migrations'))
    for (const name of TABLES) expect(replay.state.tables.some((t) => t.name === name)).toBe(true)
  })

  it('is idempotent and keeps an edited config', async () => {
    const root = skeleton()
    await runInstaller(installer, { projectRoot: root })
    writeFileSync(join(root, CONFIG_PATH), '// mine\n')
    expect(await checkIdempotent(installer, { projectRoot: root })).toEqual([])
    expect(read(root, CONFIG_PATH)).toBe('// mine\n')
  })

  it('uninstalls the wiring and keeps files and data', async () => {
    const root = skeleton()
    await runInstaller(installer, { projectRoot: root })
    await runInstaller(installer, { projectRoot: root, mode: 'uninstall' })
    expect(read(root, 'bootstrap/providers.ts')).toBe(PROVIDERS)
    expect(read(root, 'config/index.ts')).toBe(CONFIG_INDEX)
    expect(read(root, '.env')).not.toContain('OAUTH_SERVER_')
    expect(read(root, CONFIG_PATH)).toBe(CONFIG_SOURCE)
    expect(read(root, MIGRATION_PATH)).toContain("'oauth_clients'")
  })
})
