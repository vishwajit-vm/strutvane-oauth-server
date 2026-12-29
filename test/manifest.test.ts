/**
 * The package.json `strutvane` block is what the hub catalogue and `npm create strutvane` show
 * before install. These tests keep it valid (catalogue manifest format 1, `helpers/catalogue-manifest.ts`)
 * and true: the `.env` keys it lists are exactly the ones the installer writes, with the same
 * defaults and secrecy.
 */
import { mkdirSync, readFileSync, writeFileSync } from 'node:fs'
import { join } from 'node:path'
import { looksSecret, runInstaller } from '@strutvane/framework/devkit'
import { describe, expect, it } from 'vitest'
import { installer } from '../src/installer.ts'
import { tempDir } from './helpers/app.ts'
import {
  blockOf,
  envEntriesOf,
  isRecord,
  manifestProblems,
  parseEnvFile,
} from './helpers/catalogue-manifest.ts'

const packageJson: unknown = JSON.parse(
  readFileSync(new URL('../package.json', import.meta.url), 'utf8'),
)
const block = blockOf(packageJson)

/**
 * Settings whose names contain TOKEN or KEY but hold numbers: a lifetime and a rotation period.
 * They are not credentials, so they stay `"secret": false` with their defaults (the catalogue's
 * name rule reads them as credentials; renaming the keys would break every installed app).
 */
const NOT_CREDENTIALS: ReadonlyMap<string, string> = new Map([
  ['OAUTH_SERVER_ACCESS_TOKEN_TTL', 'access-token lifetime in seconds'],
  ['OAUTH_SERVER_KEY_ROTATION_DAYS', 'signing-key rotation period in days'],
])

/** The smallest app the installer runs on: providers, config index and the two env files. */
function skeleton(): string {
  const root = tempDir('oauth-manifest-')
  for (const dir of ['bootstrap', 'config', join('database', 'migrations')])
    mkdirSync(join(root, dir), { recursive: true })
  writeFileSync(
    join(root, 'bootstrap', 'providers.ts'),
    "import type { AnyProvider } from '@strutvane/framework'\n\nconst providers: readonly AnyProvider[] = []\n\nexport default providers\n",
  )
  writeFileSync(
    join(root, 'config', 'index.ts'),
    "import type { ConfigFiles } from '@strutvane/framework'\n\nexport default {} satisfies ConfigFiles\n",
  )
  writeFileSync(join(root, '.env'), 'APP_NAME=Shop\n')
  writeFileSync(join(root, '.env.example'), 'APP_NAME=\n')
  writeFileSync(join(root, 'package.json'), '{ "name": "shop", "private": true }\n')
  return root
}

describe('strutvane block', () => {
  it('follows the catalogue manifest rules, with the two numeric settings named as settings', () => {
    expect(manifestProblems(block, { notCredentials: NOT_CREDENTIALS })).toEqual([])
  })

  it('trips the catalogue name rule only on those two settings (the list cannot grow unseen)', () => {
    expect(manifestProblems(block)).toEqual([
      'installs.env[2].secret: OAUTH_SERVER_ACCESS_TOKEN_TTL looks like a credential; set "secret": true',
      'installs.env[3].secret: OAUTH_SERVER_KEY_ROTATION_DAYS looks like a credential; set "secret": true',
    ])
  })

  it('declares the numeric settings as non-secret with a whole-number default', () => {
    for (const key of NOT_CREDENTIALS.keys()) {
      const entry = envEntriesOf(block).find((candidate) => candidate.key === key)
      expect(entry?.secret).toBe(false)
      expect(entry?.example).toMatch(/^[1-9]\d*$/)
    }
  })

  it('declares no credential: signing keys are sealed in the database, never in .env', () => {
    expect(envEntriesOf(block).filter((entry) => entry.secret)).toEqual([])
  })

  it('declares the same framework range as the peer dependency and the runtime compat key', () => {
    const peers = isRecord(packageJson) ? packageJson['peerDependencies'] : undefined
    expect(isRecord(peers) ? peers['@strutvane/framework'] : undefined).toBe(block['framework'])
    expect(block['compat']).toBe(block['framework'])
  })

  it('refuses env keys written as bare names (the 0.1.0 shape)', () => {
    const old = { ...block, installs: { env: ['OAUTH_SERVER_ENABLED'] } }
    expect(manifestProblems(old)).toEqual([
      'installs.env[0]: should be an object { key, description, secret }',
    ])
  })

  it('lists exactly the .env keys the installer writes, with their defaults', async () => {
    const root = skeleton()
    const result = await runInstaller(installer, { projectRoot: root })
    expect(result.committed).toBe(true)
    const env = parseEnvFile(readFileSync(join(root, '.env'), 'utf8'))
    const example = parseEnvFile(readFileSync(join(root, '.env.example'), 'utf8'))
    const entries = envEntriesOf(block)
    expect(entries.map((entry) => entry.key)).toEqual(
      [...env.keys()].filter((key) => key !== 'APP_NAME'),
    )
    for (const entry of entries) {
      expect(example.has(entry.key)).toBe(true)
      if (entry.secret) {
        expect(entry.example).toBeUndefined()
        expect(example.get(entry.key)).toBe('')
      } else {
        expect(entry.example ?? '').toBe(env.get(entry.key))
        expect(example.get(entry.key)).toBe(looksSecret(entry.key) ? '' : env.get(entry.key))
      }
    }
  })
})
