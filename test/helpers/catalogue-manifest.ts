/**
 * The catalogue's rules for this package's own `strutvane` block (catalogue manifest format 1),
 * so CI refuses a block that the hub catalogue would refuse after the release is on npm.
 *
 * **Why a copy of the rules here.** The framework reads only the block's runtime keys (`compat`,
 * `installer`, …); the catalogue fields, `installs` included, are read by the hub catalogue tool
 * and `npm create strutvane`, and that tool is not published. These are its rules as of the hub
 * catalogue tool on vishwajit-vm/strutvane (PR #107): `catalogue/src/manifest/rules.ts`
 * (`ENV_KEY`, `SECRET_ENV_KEY`, `LIMITS`), `catalogue/src/manifest/text.ts` (one plain line) and
 * `catalogue/src/manifest/schema.ts` (`envKeySchema`, `installsSchema`, `installIssues`). The
 * hub's `node src/cli/catalogue.ts check-manifest package.json` is the full check; keep this file
 * in step with it when the manifest format changes.
 *
 * @module
 */

/** An `.env` key: upper snake case, so it works in every shell and in Docker. */
export const ENV_KEY: RegExp = /^[A-Z][A-Z0-9_]{1,63}$/

/**
 * Key names the catalogue reads as credentials. Such a key must be `"secret": true` (written
 * empty, never given a value in `.env.example`), unless the package names it as a setting.
 */
export const SECRET_ENV_KEY: RegExp =
  /(?:^|_)(?:KEY|SECRET|TOKEN|PASSWORD|PASS|PWD|PRIVATE|CREDENTIALS?|DSN)(?:_|$)/

/** The catalogue's size limits for the fields checked here. */
export const LIMITS = {
  displayName: 30,
  description: 60,
  envDescription: 120,
  envExample: 100,
  tags: 8,
  tag: 24,
} as const

/** Keys the framework's console reads after install (the catalogue ignores them). */
const RUNTIME_KEYS: ReadonlySet<string> = new Set([
  'allowConsole',
  'commands',
  'compat',
  'installer',
  'migrations',
  'templates',
])
/** Every top-level field of the catalogue manifest. */
const MANIFEST_KEYS: ReadonlySet<string> = new Set([
  'manifestVersion',
  'id',
  'displayName',
  'description',
  'category',
  'tags',
  'kind',
  'popular',
  'docs',
  'framework',
  'installs',
  'questions',
  'requires',
  'conflicts',
  'deprecated',
])
const INSTALLS_KEYS: ReadonlySet<string> = new Set([
  'config',
  'env',
  'migrations',
  'routes',
  'screens',
  'sidebar',
  'commands',
  'providers',
])
const ENV_ENTRY_KEYS: ReadonlySet<string> = new Set(['key', 'description', 'secret', 'example'])

/** One `installs.env` entry, as the catalogue reads it. */
export interface EnvEntry {
  readonly key: string
  readonly description: string
  readonly secret: boolean
  readonly example?: string
}

/** Options for {@link manifestProblems}. */
export interface ManifestRuleOptions {
  /**
   * Keys whose names look like credentials but hold plain settings (a lifetime, a count), each
   * with the reason. They stay `"secret": false` and may carry their default as `example`.
   */
  readonly notCredentials?: ReadonlyMap<string, string>
}

export const isRecord = (value: unknown): value is Record<string, unknown> =>
  typeof value === 'object' && value !== null && !Array.isArray(value)

/** Why `text` is not one plain, visible line of at most `max` characters, or `undefined`. */
export function displayTextProblem(text: unknown, max: number): string | undefined {
  if (typeof text !== 'string') return 'should be a string'
  if (text.trim().length === 0) return 'is empty'
  if (text !== text.trim()) return 'starts or ends with a space'
  if ([...text].length > max) return `is too long (at most ${max} characters)`
  if (/[\p{Cc}\p{Cf}\p{Zl}\p{Zp}]/u.test(text)) return 'must be one plain line'
  if (text !== text.normalize('NFC')) return 'is not in Unicode NFC form'
  return undefined
}

/** The `strutvane` block of a parsed `package.json`. */
export function blockOf(packageJson: unknown): Record<string, unknown> {
  const block = isRecord(packageJson) ? packageJson['strutvane'] : undefined
  if (!isRecord(block)) throw new Error('package.json has no "strutvane" object')
  return block
}

/** The `installs.env` entries of a block that passed {@link manifestProblems}. */
export function envEntriesOf(block: Record<string, unknown>): EnvEntry[] {
  const installs = block['installs']
  const env = isRecord(installs) ? installs['env'] : undefined
  if (!Array.isArray(env)) return []
  return env.filter(isRecord).map((entry) => {
    const { key, description, secret, example } = entry
    if (typeof key !== 'string' || typeof description !== 'string' || typeof secret !== 'boolean') {
      throw new Error(
        `installs.env entry ${JSON.stringify(entry)} is not { key, description, secret }`,
      )
    }
    return typeof example === 'string'
      ? { key, description, secret, example }
      : { key, description, secret }
  })
}

/**
 * Every rule broken by a `strutvane` block, as `path: message` lines; empty when it is valid.
 *
 * @example
 * manifestProblems({ ...block, installs: { env: ['MEDIA_DISK'] } })
 * // ['installs.env[0]: should be an object { key, description, secret }']
 */
export function manifestProblems(
  block: Record<string, unknown>,
  options: ManifestRuleOptions = {},
): string[] {
  const problems: string[] = []
  const report = (path: string, message: string): void => {
    problems.push(`${path}: ${message}`)
  }
  for (const key of Object.keys(block)) {
    if (!RUNTIME_KEYS.has(key) && !MANIFEST_KEYS.has(key)) report(key, 'is not a known field')
  }
  if (block['manifestVersion'] !== 1) report('manifestVersion', 'must be 1')
  for (const [field, max] of [
    ['displayName', LIMITS.displayName],
    ['description', LIMITS.description],
  ] as const) {
    const problem = displayTextProblem(block[field], max)
    if (problem !== undefined) report(field, problem)
  }
  const tags = block['tags']
  if (tags !== undefined) {
    if (!Array.isArray(tags) || tags.length > LIMITS.tags)
      report('tags', `must be a list of at most ${LIMITS.tags}`)
    else
      tags.forEach((tag, index) => {
        if (
          typeof tag !== 'string' ||
          tag.length > LIMITS.tag ||
          !/^[a-z0-9]+(?:-[a-z0-9]+)*$/.test(tag)
        ) {
          report(`tags[${index}]`, 'must be lower-case words joined by dashes')
        }
      })
  }
  const installs = block['installs']
  if (installs === undefined) return problems
  if (!isRecord(installs)) {
    report('installs', 'should be an object')
    return problems
  }
  for (const key of Object.keys(installs)) {
    if (!INSTALLS_KEYS.has(key)) report(`installs.${key}`, 'is not a known field')
  }
  const env = installs['env']
  if (env === undefined) return problems
  if (!Array.isArray(env)) {
    report('installs.env', 'should be a list')
    return problems
  }
  const seen = new Set<string>()
  env.forEach((entry: unknown, index) => {
    const at = `installs.env[${index}]`
    if (!isRecord(entry)) {
      report(at, 'should be an object { key, description, secret }')
      return
    }
    for (const field of Object.keys(entry)) {
      if (!ENV_ENTRY_KEYS.has(field)) report(`${at}.${field}`, 'is not a known field')
    }
    const { key, description, secret, example } = entry
    if (typeof key !== 'string' || !ENV_KEY.test(key))
      report(`${at}.key`, 'must be UPPER_SNAKE_CASE')
    else if (seen.has(key)) report(`${at}.key`, `lists ${key} twice`)
    else seen.add(key)
    const text = displayTextProblem(description, LIMITS.envDescription)
    if (text !== undefined) report(`${at}.description`, text)
    if (typeof secret !== 'boolean') report(`${at}.secret`, 'should be true or false')
    if (
      example !== undefined &&
      (typeof example !== 'string' || example.length > LIMITS.envExample)
    ) {
      report(`${at}.example`, `should be a string of at most ${LIMITS.envExample} characters`)
    }
    if (typeof key !== 'string') return
    if (secret === true && example !== undefined) {
      report(`${at}.example`, `${key} is secret, so it must not have an example value`)
    }
    if (secret !== true && SECRET_ENV_KEY.test(key) && options.notCredentials?.has(key) !== true) {
      report(`${at}.secret`, `${key} looks like a credential; set "secret": true`)
    }
  })
  return problems
}

/** `KEY=value` pairs of an env file (comments skipped, surrounding quotes removed). */
export function parseEnvFile(text: string): Map<string, string> {
  const values = new Map<string, string>()
  for (const line of text.split(/\r?\n/)) {
    const match = /^([A-Z][A-Z0-9_]*)=(.*)$/.exec(line)
    if (match?.[1] === undefined) continue
    const raw = match[2] ?? ''
    const quoted = /^(["'])(.*)\1$/.exec(raw)
    values.set(match[1], quoted?.[2] ?? raw)
  }
  return values
}
