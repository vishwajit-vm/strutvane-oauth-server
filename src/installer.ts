/**
 * `node strut install:oauth-server`: installs the OAuth server into an app (RFC-0031 §11.1).
 *
 * Writes `config/oauth-server.ts` and the migration (once; an edited file is kept), adds the
 * `.env` keys, the provider and the config entry. It cannot do two things, and says so:
 *
 * - **Make the first signing key:** the installer has no database (the tables don't exist until
 *   `node strut migrate`). The token endpoint answers `oauth_signing_key_missing` until
 *   `node strut oauth:keys:rotate` runs.
 * - **Exempt the protocol paths from CSRF:** the framework's app patcher can't edit
 *   `config/session.ts` yet, so it prints the line to add. The endpoints ignore cookies, but the
 *   framework's CSRF check runs first and would answer 419 to a same-site client whose request
 *   also carries a session cookie.
 *
 * @module
 */
import type { DevkitInstallContext, DevkitInstaller } from '@strutvane/framework/devkit'
import { CSRF_EXEMPT_PATHS } from './http/discovery.ts'
import { CONFIG_PATH, CONFIG_SOURCE, MIGRATION_PATH, migrationSource } from './install/stubs.ts'

const ENV_KEYS = [
  'OAUTH_SERVER_ENABLED',
  'OAUTH_SERVER_AUDIENCE',
  'OAUTH_SERVER_ACCESS_TOKEN_TTL',
  'OAUTH_SERVER_KEY_ROTATION_DAYS',
] as const
const PROVIDER = {
  specifier: '@strutvane/oauth-server/provider',
  name: 'OAuthServerServiceProvider',
}
const CONFIG = { specifier: './oauth-server.ts', name: 'oauthServer' }

/**
 * The installer.
 *
 * @example
 * // package.json "strutvane": { "installer": "./dist/installer.mjs" }
 */
export const installer: DevkitInstaller = {
  name: '@strutvane/oauth-server',
  description: 'OAuth server: config, tables, provider and .env keys',
  async install(ctx: DevkitInstallContext): Promise<void> {
    await writeOnce(ctx, CONFIG_PATH, CONFIG_SOURCE)
    await writeOnce(ctx, MIGRATION_PATH, migrationSource())
    await ctx.env.add('OAuth server (@strutvane/oauth-server)', [
      {
        key: 'OAUTH_SERVER_ENABLED',
        value: 'true',
        comment: 'Serve the OAuth endpoints (/oauth/token, /oauth/jwks, discovery)',
      },
      {
        key: 'OAUTH_SERVER_AUDIENCE',
        value: '',
        comment: "The access tokens' aud claim; empty: the APP_URL origin",
      },
      {
        key: 'OAUTH_SERVER_ACCESS_TOKEN_TTL',
        value: '600',
        comment: 'Access-token lifetime in seconds (at most 3600)',
      },
      {
        key: 'OAUTH_SERVER_KEY_ROTATION_DAYS',
        value: '90',
        comment: 'Rotate the signing key after this many days',
      },
    ])
    await ctx.app.addProvider(PROVIDER)
    await ctx.app.addConfig(CONFIG)
    ctx.log.info(
      'Next: run `node strut migrate`, then `node strut oauth:keys:rotate` to make the first signing key.',
    )
    ctx.log.info(
      `Add the OAuth endpoints to csrf.except in config/session.ts: ${CSRF_EXEMPT_PATHS.map((path) => `'${path}'`).join(', ')}. They authenticate clients, never cookies.`,
    )
    ctx.log.info(
      'Declare your API scopes in config/oauth-server.ts, then create a client with `node strut oauth:client:create`.',
    )
  },
  async uninstall(ctx: DevkitInstallContext): Promise<void> {
    await ctx.app.removeProvider(PROVIDER)
    await ctx.app.removeConfig(CONFIG)
    await ctx.env.remove(ENV_KEYS)
    ctx.log.info(
      `Kept ${CONFIG_PATH}, the migration and the oauth_* tables (clients, grants, sealed keys). Remove them yourself if you no longer need them.`,
    )
  },
}

export default installer

async function writeOnce(ctx: DevkitInstallContext, path: string, source: string): Promise<void> {
  if (await ctx.fs.exists(path)) ctx.log.info(`${path} exists; kept as it is.`)
  else await ctx.fs.write(path, source)
}
