/**
 * Protocol responses (RFC-0031 §5.1, §10.3).
 *
 * - **Wire format:** protocol endpoints answer in the OAuth format the specs require
 *   (`{"error": …, "error_description": …}`, RFC 6749 §5.2), the deliberate exception to RFC 9457
 *   that RFC-0031 records. The description comes from the catalog and never echoes input.
 * - **Headers on every answer:** `Cache-Control: no-store` and `Pragma: no-cache` (RFC 6749 §5.1),
 *   `nosniff`, no referrer, no framing. Public metadata (discovery, JWKS) is cacheable for 5
 *   minutes and readable cross-origin without credentials.
 * - **HTML-inert JSON:** `<`, `>` and `&` are escaped, so a body pasted into a page never forms a
 *   tag.
 *
 * @module
 */
import { ERROR_TITLES, OAuthError } from '../errors.ts'
import { formatMessage, type MessageCatalog } from '../messages.ts'

/** Headers on every protocol answer. */
export const BASE_HEADERS: Readonly<Record<string, string>> = Object.freeze({
  'content-type': 'application/json; charset=utf-8',
  'cache-control': 'no-store',
  pragma: 'no-cache',
  'x-content-type-options': 'nosniff',
  'referrer-policy': 'no-referrer',
  'x-frame-options': 'DENY',
})

/**
 * `value` as JSON with `<`, `>` and `&` escaped.
 *
 * @example
 * inertJson({ a: '<b>' }) // '{"a":"\\u003cb\\u003e"}'
 */
export function inertJson(value: unknown): string {
  return JSON.stringify(value)
    .replace(/</g, '\\u003c')
    .replace(/>/g, '\\u003e')
    .replace(/&/g, '\\u0026')
}

/**
 * A protocol JSON answer.
 *
 * @example
 * json(200, { active: false })
 */
export function json(
  status: number,
  value: unknown,
  extra: Readonly<Record<string, string>> = {},
): Response {
  return new Response(inertJson(value), { status, headers: { ...BASE_HEADERS, ...extra } })
}

/**
 * Public metadata (discovery, JWKS): cacheable for 5 minutes, readable cross-origin without
 * credentials (RFC-0031 §5.1).
 *
 * @example
 * metadata({ keys })
 */
export function metadata(value: unknown): Response {
  return json(200, value, {
    'cache-control': 'public, max-age=300',
    pragma: '',
    'access-control-allow-origin': '*',
  })
}

/**
 * An empty `200` (a successful revocation, RFC 7009 §2.2).
 *
 * @example
 * return ok()
 */
export function ok(): Response {
  const headers: Record<string, string> = { ...BASE_HEADERS }
  delete headers['content-type']
  return new Response(null, { status: 200, headers })
}

/**
 * The OAuth error answer for `error`.
 *
 * - `401 invalid_client` carries `WWW-Authenticate: Basic` (RFC 6749 §5.2) when the client tried
 *   the Authorization header, and `invalid_token` / `insufficient_scope` carry a `Bearer`
 *   challenge with no reason (RFC 6750 §3).
 * - `429` carries `Retry-After`.
 *
 * @example
 * oauthErrorResponse(new OAuthError('oauth_client_auth_failed'), catalog, { basicChallenge: true })
 */
export function oauthErrorResponse(
  error: OAuthError,
  catalog: MessageCatalog,
  options: { readonly basicChallenge?: boolean } = {},
): Response {
  const extra: Record<string, string> = {}
  if (error.error === 'invalid_client' && options.basicChallenge === true)
    extra['www-authenticate'] = 'Basic realm="oauth", charset="UTF-8"'
  if (error.error === 'invalid_token' || error.error === 'insufficient_scope')
    extra['www-authenticate'] = `Bearer realm="oauth", error="${error.error}"`
  if (error.retryAfter !== undefined) extra['retry-after'] = String(error.retryAfter)
  return json(
    error.status,
    {
      error: error.error,
      error_description: formatMessage(`oauth.reason.${error.reason}`, error.params, catalog),
      // The Strutvane code, for developers (RFC-0003); OAuth clients read `error`.
      code: error.reason,
      title: ERROR_TITLES[error.error],
    },
    extra,
  )
}

/**
 * `405` for a known endpoint called with the wrong method, with `Allow`.
 *
 * @example
 * methodNotAllowed('GET', ['POST'], catalog)
 */
export function methodNotAllowed(
  method: string,
  allowed: readonly string[],
  catalog: MessageCatalog,
): Response {
  const response = oauthErrorResponse(
    new OAuthError('oauth_method_not_allowed', {
      params: { method: /^[A-Z]{1,10}$/.test(method) ? method : '?' },
    }),
    catalog,
  )
  response.headers.set('allow', allowed.join(', '))
  return response
}
