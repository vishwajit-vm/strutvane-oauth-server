/**
 * The `oauth:*` commands for `node strut` (package.json `strutvane.commands`).
 *
 * **Why this module exists.** `node strut` finds a package's commands through
 * `strutvane.commands` and parses them before the app boots. On framework 0.5 it never sees the
 * commands a provider adds with `app.addCommand()` (providers only run when the app boots), so
 * without this entry the commands the installer tells people to run (`oauth:keys:rotate`,
 * `oauth:client:create`) and the scheduled `oauth:purge` / `oauth:keys:rotate --if-due` answered
 * "Unknown command".
 *
 * Each command here has the provider's name, help, arguments, flags and destructive flag, so the
 * CLI can list, parse and guard it. When it runs, it boots the app and runs the command the
 * provider registered: one implementation, with the same services and settings as the running
 * app. The app is always shut down afterwards, also when the command fails.
 *
 * @module
 */
import { type Application, loadApplication } from '@strutvane/framework'
import type { AnyCommand, CommandContext, CommandOutcome } from '@strutvane/framework/console'
import { asCliFailure, oauthCommands } from './commands.ts'
import { OAuthError } from './errors.ts'

/** How the commands get the app (tests pass a loader that returns an app they built). */
export interface OAuthCliDeps {
  readonly load: (root: string) => Promise<Application>
}

const DEFAULT_DEPS: OAuthCliDeps = { load: loadApplication }

/**
 * Stand-in for the definitions' service and runner. Never called: every `run` is replaced by one
 * that delegates to the booted app's own command.
 */
function notBooted(): never {
  throw new OAuthError('oauth_unavailable', {
    message: 'The OAuth commands run inside a booted app: use node strut.',
  })
}

/** Read through a function so TypeScript does not narrow the state across `await app.boot()`. */
const isBooted = (app: Application): boolean => app.state === 'booted'

/**
 * Run the command named `name` that the app's providers registered, in the booted app.
 *
 * Boots the app unless it is already booted, and shuts down only an app it booted itself.
 *
 * @throws OAuthError (`oauth_invalid_config`) when the provider is not registered
 */
async function runRegistered(
  app: Application,
  name: string,
  ctx: CommandContext,
): Promise<CommandOutcome | undefined> {
  const owned = !isBooted(app)
  try {
    if (owned) await app.boot()
    const command = app.commands.find((candidate) => candidate.name === name)
    if (command === undefined)
      throw new OAuthError('oauth_invalid_config', {
        params: { detail: 'the OAuth server provider is not registered' },
        message: `${name} needs the OAuth server provider: add OAuthServerServiceProvider to bootstrap/providers.ts (node strut install:oauth-server does it).`,
      })
    return await command.run(ctx)
  } finally {
    if (owned && isBooted(app)) await app.shutdown()
  }
}

/**
 * The commands the CLI loads: the provider's `oauth:*` commands, each booting the app to run.
 *
 * @example
 * // package.json: "strutvane": { "commands": "./dist/cli.mjs" }
 * export default oauthCliCommands()
 */
export function oauthCliCommands(deps: OAuthCliDeps = DEFAULT_DEPS): readonly AnyCommand[] {
  return oauthCommands(notBooted, notBooted).map(
    (definition): AnyCommand => ({
      ...definition,
      // runRegistered's own refusal (the provider missing) is a configuration problem, exit 3.
      run: async (ctx: CommandContext) => {
        try {
          return await runRegistered(
            await deps.load(ctx.requireProject().root),
            definition.name,
            ctx,
          )
        } catch (error) {
          throw asCliFailure(error)
        }
      },
    }),
  )
}

/** The commands `node strut` loads (its default export). */
const commands: readonly AnyCommand[] = oauthCliCommands()

export default commands
