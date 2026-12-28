/**
 * The protocol endpoints, answered by the `oauth.endpoints` `http.onRequest` handler
 * (`before: 'auth.identity'`, RFC-0031 §4.4, §5.1).
 *
 * **Why a hook, not routes?** The handler runs before auth's identity resolution, so auth's
 * `tenant_required` answer can't block the token endpoint and a client's Basic credentials are
 * never mistaken for anything of auth's. A hook answers by setting `response`; for every other
 * path it returns `undefined` and the request goes on unchanged.
 *
 * **The rules every protocol request follows:**
 * - exact paths and methods: POST for token, revocation and introspection; GET (or HEAD) for the
 *   metadata and JWKS; anything else on these paths is `405`;
 * - cookies are ignored (only the client's own credentials count), and nothing reads the actor;
 * - bodies through `form.ts` (type, size, duplicates);
 * - rate limits through `limiter.ts`: failed authentications per address, then per client;
 * - an unexpected error is logged by name and code and answered `500 server_error`, never with
 *   its message.
 *
 * @module
 */

import type { Logger } from '@strutvane/framework/contracts'
import type { HttpRequestHookPayload } from '@strutvane/framework/http'
import {
  authenticateClient,
  type PresentedCredentials,
  presentedCredentials,
} from '../client-auth.ts'
import { isClientId } from '../credentials.ts'
import type { Digests } from '../digest.ts'
import { errorFields, isOAuthError, OAuthError } from '../errors.ts'
import type { OAuthAudit } from '../events.ts'
import type { KeyRing } from '../keys/key-ring.ts'
import type { LimitKind, OAuthLimiter } from '../limiter.ts'
import type { MessageCatalog } from '../messages.ts'
import type { OAuthServerSettings } from '../settings.ts'
import type { ClientRecord, ClientStore } from '../store/clients.ts'
import type { TokenService } from '../token-service.ts'
import { metadataDocument, PATHS } from './discovery.ts'
import { type Form, readForm } from './form.ts'
import { json, metadata, methodNotAllowed, oauthErrorResponse, ok } from './respond.ts'

/** What the endpoints need. Getters resolve lazily: the app binds some services after register. */
export interface EndpointDeps {
  readonly settings: OAuthServerSettings
  readonly issuer: string
  readonly tokens: () => TokenService
  readonly clients: () => ClientStore
  readonly digests: () => Digests
  readonly ring: () => KeyRing
  readonly limiter: () => OAuthLimiter
  readonly audit: () => OAuthAudit
  readonly logger: () => Logger
  readonly catalog: MessageCatalog
  readonly now: () => number
}

/** The hook control member used: stop the chain once answered. */
export interface HookStop {
  stop(): void
}

/** A handler for one POST endpoint, given the authenticated client and the form. */
type ClientHandler = (client: ClientRecord, form: Form) => Promise<Response>

/**
 * The `http.onRequest` handler (see the module docs).
 *
 * @example
 * hooks.on(HTTP_HOOKS.request, createEndpoints(deps), { name: 'oauth.endpoints', before: 'auth.identity' })
 */
export function createEndpoints(
  deps: EndpointDeps,
): (
  payload: HttpRequestHookPayload,
  control?: HookStop,
) => Promise<HttpRequestHookPayload | undefined> {
  const posts: Readonly<
    Record<string, { readonly limit: LimitKind; readonly handle: ClientHandler }>
  > = {
    [PATHS.token]: { limit: 'token', handle: (client, form) => token(deps, client, form) },
    [PATHS.revoke]: {
      limit: 'revoke',
      async handle(client, form) {
        await deps.tokens().revoke(client, required(form, 'token'))
        return ok()
      },
    },
    [PATHS.introspect]: {
      limit: 'introspect',
      async handle(client, form) {
        return json(200, await deps.tokens().introspect(client, required(form, 'token')))
      },
    },
  }
  const gets: Readonly<Record<string, () => Promise<Response>>> = {
    [PATHS.jwks]: async () => metadata({ keys: await deps.ring().jwks(deps.now()) }),
    [PATHS.oauthMetadata]: async () => metadata(metadataDocument(deps.issuer, deps.settings)),
    [PATHS.openidMetadata]: async () => metadata(metadataDocument(deps.issuer, deps.settings)),
  }

  let warnedAddress = false
  return async (payload, control) => {
    if (payload.response !== undefined) return undefined
    const { request } = payload
    const path = new URL(request.url).pathname
    const post = posts[path]
    const get = gets[path]
    if (post === undefined && get === undefined) return undefined
    let response: Response
    let basicChallenge = false
    try {
      if (get !== undefined) {
        if (request.method !== 'GET' && request.method !== 'HEAD')
          response = methodNotAllowed(request.method, ['GET', 'HEAD'], deps.catalog)
        else response = await get()
      } else if (post !== undefined && request.method !== 'POST') {
        response = methodNotAllowed(request.method, ['POST'], deps.catalog)
      } else if (post !== undefined) {
        if (payload.clientAddress === undefined && !warnedAddress) {
          warnedAddress = true
          deps
            .logger()
            .warn(
              'oauth-server: the client address is unknown, so failed-authentication limits share one bucket',
              {
                hint: 'Run the app where the framework can see the client address, or configure trustProxy behind a proxy.',
              },
            )
        }
        basicChallenge = request.headers.has('authorization')
        const { client, form } = await authenticated(deps, request, payload.clientAddress)
        await deps.limiter().client(post.limit, client.clientId)
        response = await post.handle(client, form)
      } else return undefined
    } catch (error) {
      response = failure(deps, error, basicChallenge)
    }
    if (request.method === 'HEAD')
      response = new Response(null, { status: response.status, headers: response.headers })
    // Answered: later handlers (auth's identity, its tenant check) must not run or answer instead.
    control?.stop()
    return { ...payload, response }
  }
}

/** Read the form and authenticate the client, counting failures per address. */
async function authenticated(
  deps: EndpointDeps,
  request: Request,
  address: string | undefined,
): Promise<{ readonly client: ClientRecord; readonly form: Form }> {
  const form = await readForm(request)
  let presented: PresentedCredentials
  try {
    presented = presentedCredentials(request, form)
  } catch (error) {
    if (isOAuthError(error) && error.reason === 'oauth_client_auth_failed')
      await failed(deps, address, undefined)
    throw error
  }
  const claimed =
    presented.clientId !== undefined && isClientId(presented.clientId)
      ? presented.clientId
      : undefined
  if (claimed === undefined) {
    await failed(deps, address, undefined)
    throw new OAuthError('oauth_client_auth_failed', { message: 'malformed or missing client id' })
  }
  await deps.limiter().attempt(address, claimed)
  try {
    const client = await authenticateClient(presented, {
      clients: deps.clients(),
      digests: deps.digests(),
      now: deps.now(),
    })
    await deps.limiter().succeeded(address, claimed)
    return { client, form }
  } catch (error) {
    if (isOAuthError(error) && error.reason === 'oauth_client_auth_failed')
      await failed(deps, address, claimed)
    throw error
  }
}

/** Record a failed client authentication; one that named no client counts against the address. */
async function failed(
  deps: EndpointDeps,
  address: string | undefined,
  clientId: string | undefined,
): Promise<void> {
  // Counted first: once an address is over its budget, its failures are refused without writing
  // more audit events, so a flood can't fill the log.
  if (clientId === undefined) await deps.limiter().anonymousFailure(address)
  await deps.audit().emit('oauth.client_auth.failed', {
    // Only a well-formed id is recorded, so the audit can't be stuffed with arbitrary text.
    clientId: clientId ?? null,
    address: address === undefined ? null : address.slice(0, 64),
  })
}

async function token(deps: EndpointDeps, client: ClientRecord, form: Form): Promise<Response> {
  const grantType = required(form, 'grant_type')
  if (grantType !== 'client_credentials') throw new OAuthError('oauth_unsupported_grant_type')
  return json(200, await deps.tokens().clientCredentials(client, form.get('scope')))
}

function required(form: Form, name: string): string {
  const value = form.get(name)
  if (value === undefined || value === '')
    throw new OAuthError('oauth_missing_parameter', { params: { name } })
  return value
}

function failure(deps: EndpointDeps, error: unknown, basicChallenge: boolean): Response {
  if (isOAuthError(error)) {
    if (error.status >= 500)
      deps.logger().error('oauth-server: a protocol request failed', errorFields(error))
    return oauthErrorResponse(error, deps.catalog, { basicChallenge })
  }
  deps.logger().error('oauth-server: a protocol request failed unexpectedly', errorFields(error))
  return oauthErrorResponse(new OAuthError('oauth_server_error'), deps.catalog)
}
