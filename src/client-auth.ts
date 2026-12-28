/**
 * Client authentication at the token, revocation and introspection endpoints (RFC 6749 §2.3,
 * RFC-0031 §5.2): `client_secret_basic` (preferred) and `client_secret_post`.
 *
 * - **One method per request** (RFC 6749 §2.3): a secret in both the header and the body is
 *   `invalid_request`. A `client_id` in the body next to Basic must name the same client.
 * - **The same answer for every failure** (T-20): unknown client, wrong secret, expired or revoked
 *   secret, revoked client and a public client all give `401 invalid_client`. The work is the same
 *   too: the secret is compared against a fixed number of digest slots (padded with nothing for an
 *   unknown client), in constant time.
 * - **Strict formats first:** a client id or secret that isn't well formed (prefix, alphabet,
 *   checksum) fails without a database read.
 * - A secret digested under an older `APP_KEY` is re-digested under the current one after a
 *   successful use (`digest.ts`).
 *
 * @module
 */
import { isClientId, isClientSecret } from './credentials.ts'
import type { Digests } from './digest.ts'
import { OAuthError } from './errors.ts'
import type { Form } from './http/form.ts'
import {
  type ClientRecord,
  type ClientStore,
  MAX_ACTIVE_SECRETS,
  type SecretRecord,
} from './store/clients.ts'

/**
 * The credentials a request presented, before checking them.
 *
 * @example
 * const presented = presentedCredentials(request, form)
 */
export interface PresentedCredentials {
  readonly clientId: string | undefined
  readonly secret: string | undefined
  /** The client tried the Authorization header (the 401 then carries a Basic challenge). */
  readonly viaHeader: boolean
}

/**
 * Read the client's credentials from the Authorization header and the form.
 *
 * @throws OAuthError `oauth_client_auth_ambiguous` (secrets both ways), `oauth_client_auth_failed`
 *   (a malformed Basic header, or ids that disagree).
 * @example
 * const presented = presentedCredentials(request, form)
 */
export function presentedCredentials(request: Request, form: Form): PresentedCredentials {
  const header = request.headers.get('authorization')
  const bodyId = form.get('client_id')
  const bodySecret = form.get('client_secret')
  if (header === null) return { clientId: bodyId, secret: bodySecret, viaHeader: false }
  const match = /^Basic ([A-Za-z0-9+/]+={0,2})$/i.exec(header.trim())
  if (match?.[1] === undefined || match[1].length > 1_024)
    throw new OAuthError('oauth_client_auth_failed', { message: 'malformed Basic header' })
  if (bodySecret !== undefined) throw new OAuthError('oauth_client_auth_ambiguous')
  const decoded = Buffer.from(match[1], 'base64').toString('utf8')
  const colon = decoded.indexOf(':')
  if (colon === -1)
    throw new OAuthError('oauth_client_auth_failed', { message: 'malformed Basic header' })
  let clientId: string
  let secret: string
  try {
    // RFC 6749 §2.3.1: both parts are form-urlencoded before Base64.
    clientId = decodeURIComponent(decoded.slice(0, colon).replace(/\+/g, ' '))
    secret = decodeURIComponent(decoded.slice(colon + 1).replace(/\+/g, ' '))
  } catch {
    throw new OAuthError('oauth_client_auth_failed', { message: 'malformed Basic header' })
  }
  if (bodyId !== undefined && bodyId !== clientId)
    throw new OAuthError('oauth_client_auth_failed', { message: 'client ids disagree' })
  return { clientId, secret, viaHeader: true }
}

/**
 * Check presented credentials and return the authenticated confidential client.
 *
 * @throws OAuthError `oauth_client_auth_failed` for every failure (see the module docs).
 * @example
 * const client = await authenticateClient(presented, { clients, digests, now })
 */
export async function authenticateClient(
  presented: PresentedCredentials,
  deps: { readonly clients: ClientStore; readonly digests: Digests; readonly now: number },
): Promise<ClientRecord> {
  const failed = (why: string): OAuthError =>
    new OAuthError('oauth_client_auth_failed', { message: why })
  const { clientId, secret } = presented
  if (clientId === undefined || secret === undefined) throw failed('missing credentials')
  if (!isClientId(clientId) || !isClientSecret(secret)) {
    compareSlots(deps.digests, secret, [])
    throw failed('malformed credentials')
  }
  const client = await deps.clients.find(clientId)
  // Always queried, so an unknown client takes the same path (and time) as a known one.
  const secrets = await deps.clients.activeSecrets(clientId, deps.now)
  const matched = compareSlots(deps.digests, secret, secrets)
  if (
    client === undefined ||
    matched === undefined ||
    client.revokedAt !== undefined ||
    client.type !== 'confidential'
  )
    throw failed('authentication failed')
  if (deps.digests.isStale(matched))
    await deps.clients.redigest(matched.id, deps.digests.make(secret))
  return client
}

/**
 * Compare `secret` against exactly {@link MAX_ACTIVE_SECRETS} slots (padding with "no digest"),
 * all of them, so the time taken doesn't depend on how many secrets the client has or which one
 * matched.
 */
function compareSlots(
  digests: Digests,
  secret: string,
  secrets: readonly SecretRecord[],
): SecretRecord | undefined {
  let matched: SecretRecord | undefined
  for (let i = 0; i < MAX_ACTIVE_SECRETS; i++) {
    const candidate = secrets[i]
    if (digests.matches(secret, candidate) && candidate !== undefined && matched === undefined)
      matched = candidate
  }
  return matched
}
