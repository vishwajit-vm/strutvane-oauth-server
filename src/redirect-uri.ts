/**
 * Redirect URIs: what may be registered, how a request's `redirect_uri` is matched, and how the
 * answer is put on it.
 *
 * **Registration** (RFC 9700 §2.1, RFC 8252 §7): an absolute URI with no fragment, no wildcards
 * and no credentials, and one of
 * - `https://…` (web apps);
 * - `http://` on a loopback host (`127.0.0.1`, `[::1]`, `localhost`): native apps and local
 *   development;
 * - a private-use scheme in reverse-domain form with a dot (`com.example.app:/callback`): native
 *   apps. `javascript:`, `data:`, `file:`, `vbscript:` and friends never are.
 *
 * **Matching is exact string comparison** (RFC 9700 §4.1.3). The one exception is the one the
 * RFCs require: for a registered **loopback IP** URI the port may differ (RFC 8252 §7.3, RFC 9700
 * §2.1), because a native app picks a free port at run time. Scheme, host, path and query must
 * still match exactly.
 *
 * Until a `redirect_uri` has matched, nothing is ever sent to it: an error is shown on our own
 * page instead (RFC 6749 §4.1.2.1), so a crafted link can't turn the server into an open redirect.
 *
 * @module
 */
import { OAuthError } from './errors.ts'

/** The most redirect URIs one client may register. */
export const MAX_REDIRECT_URIS = 10

/** The longest redirect URI accepted. */
export const MAX_REDIRECT_LENGTH = 2_000

const LOOPBACK_IPS = ['127.0.0.1', '[::1]']
const LOOPBACK_HOSTS = [...LOOPBACK_IPS, 'localhost']
const PRIVATE_SCHEME = /^[a-z][a-z0-9+-]*(\.[a-z0-9+-]+)+:$/
const FORBIDDEN_SCHEMES = ['javascript:', 'data:', 'file:', 'vbscript:', 'blob:', 'about:', 'ftp:', 'ws:', 'wss:']

/**
 * Why a URI can't be registered, or `undefined` when it can.
 *
 * @example
 * redirectUriProblem('http://example.com/cb') // 'plain http is only allowed on a loopback host'
 */
export function redirectUriProblem(value: string): string | undefined {
  if (value.length === 0 || value.length > MAX_REDIRECT_LENGTH)
    return `must be 1 to ${MAX_REDIRECT_LENGTH} characters`
  if (/[\s\u0000-\u001f\u007f\\*]/.test(value)) return 'must not contain spaces, backslashes, control characters or wildcards'
  let url: URL
  try {
    url = new URL(value)
  } catch {
    return 'must be an absolute URI'
  }
  if (value.includes('#')) return 'must not have a fragment'
  if (url.username !== '' || url.password !== '') return 'must not carry credentials'
  if (FORBIDDEN_SCHEMES.includes(url.protocol)) return `the ${url.protocol} scheme is never allowed`
  if (url.protocol === 'https:') return url.hostname === '' ? 'must name a host' : undefined
  if (url.protocol === 'http:')
    return LOOPBACK_HOSTS.includes(url.hostname) ? undefined : 'plain http is only allowed on a loopback host'
  if (PRIVATE_SCHEME.test(url.protocol)) return undefined
  return 'must be https, http on a loopback host, or a reverse-domain app scheme such as com.example.app:/callback'
}

/**
 * Validate a client's redirect URIs at registration.
 *
 * @throws TypeError naming the bad URI and why (registration is an operator action, not a request).
 * @example
 * checkRedirectUris(['https://app.example.com/callback'])
 */
export function checkRedirectUris(values: readonly string[]): readonly string[] {
  if (values.length > MAX_REDIRECT_URIS)
    throw new TypeError(`A client may register at most ${MAX_REDIRECT_URIS} redirect URIs.`)
  const out: string[] = []
  for (const value of values) {
    const problem = redirectUriProblem(value)
    if (problem !== undefined) throw new TypeError(`Redirect URI "${value.slice(0, 200)}" ${problem}.`)
    if (!out.includes(value)) out.push(value)
  }
  return out
}

/**
 * The registered URI that `requested` matches (see the module docs), or `undefined`.
 *
 * @example
 * matchRedirectUri('http://127.0.0.1:53111/cb', ['http://127.0.0.1/cb']) // 'http://127.0.0.1/cb'
 */
export function matchRedirectUri(requested: string, registered: readonly string[]): string | undefined {
  if (registered.includes(requested)) return requested
  if (requested.length > MAX_REDIRECT_LENGTH) return undefined
  let asked: URL
  try {
    asked = new URL(requested)
  } catch {
    return undefined
  }
  if (asked.protocol !== 'http:' || !LOOPBACK_IPS.includes(asked.hostname)) return undefined
  for (const candidate of registered) {
    let url: URL
    try {
      url = new URL(candidate)
    } catch {
      continue
    }
    if (url.protocol !== 'http:' || !LOOPBACK_IPS.includes(url.hostname)) continue
    // Same URI except the port: compare everything else as the client wrote it.
    if (withoutPort(requested) === withoutPort(candidate) && asked.hash === '') return candidate
  }
  return undefined
}

/** `http://127.0.0.1:5000/cb?x` → `http://127.0.0.1/cb?x`, on the raw text (no normalisation). */
function withoutPort(value: string): string {
  return value.replace(/^(http:\/\/(?:127\.0\.0\.1|\[::1\]))(?::\d{1,5})?(?=[/?]|$)/, '$1')
}

/**
 * `redirectUri` with `params` added to its query (an existing query is kept, RFC 6749 §3.1.2).
 *
 * @example
 * withParams('https://app.example.com/cb?tab=1', { code: 'sv_ac_…', state: 'xyz' })
 */
export function withParams(redirectUri: string, params: Readonly<Record<string, string | undefined>>): string {
  const url = new URL(redirectUri)
  for (const [name, value] of Object.entries(params)) if (value !== undefined) url.searchParams.set(name, value)
  return url.toString()
}

/**
 * The CSP `form-action` source that lets the consent form's answer reach `redirectUri`: browsers
 * apply `form-action` to the redirect after a form post, so without it the redirect is blocked.
 *
 * @example
 * formActionSource('com.example.app:/cb') // 'com.example.app:'
 */
export function formActionSource(redirectUri: string): string {
  const url = new URL(redirectUri)
  return url.protocol === 'http:' || url.protocol === 'https:' ? url.origin : url.protocol
}

/**
 * Require that `requested` matches one of `registered`.
 *
 * @throws OAuthError `oauth_redirect_uri_mismatch`.
 * @example
 * const redirectUri = requireRedirectUri(query.redirect_uri, client.redirectUris)
 */
export function requireRedirectUri(requested: string | undefined, registered: readonly string[]): string {
  if (requested === undefined || requested === '')
    throw new OAuthError('oauth_missing_parameter', { params: { name: 'redirect_uri' } })
  if (matchRedirectUri(requested, registered) === undefined) throw new OAuthError('oauth_redirect_uri_mismatch')
  return requested
}
