/**
 * Authorization server metadata (RFC 8414) at `/.well-known/oauth-authorization-server`, and the
 * same document at `/.well-known/openid-configuration` so OpenID Connect libraries find the
 * endpoints too (RFC-0031 §5.1).
 *
 * Milestone A lists only what it serves: the client credentials grant, the token, revocation,
 * introspection and JWKS endpoints. The authorization endpoint, `authorization_code`, refresh
 * tokens and the OpenID Connect fields (`userinfo_endpoint`, `id_token_signing_alg_values_supported`,
 * `subject_types_supported`) arrive with milestone B; advertising them now would send clients to
 * endpoints that don't exist. Every URL is built from the configured issuer, never from the
 * request's `Host`.
 *
 * @module
 */
import type { OAuthServerSettings } from '../settings.ts'

/** The paths this package answers. */
export const PATHS = {
  token: '/oauth/token',
  revoke: '/oauth/revoke',
  introspect: '/oauth/introspect',
  jwks: '/oauth/jwks',
  oauthMetadata: '/.well-known/oauth-authorization-server',
  openidMetadata: '/.well-known/openid-configuration',
} as const

/**
 * The protocol endpoints that authenticate clients, never cookies.
 *
 * **No CSRF exception is needed for them**: the framework checks CSRF only on unsafe requests
 * that carry the session cookie, and an OAuth client sends none. An app whose clients do send the
 * cookie (a browser-based tool on the same site) can exempt them in `bootstrap/app.ts` with
 * `m.validateCsrfTokens({ except: CSRF_EXEMPT_PATHS.map((path) => path.slice(1)) })` (patterns are
 * written without the leading slash).
 *
 * @example
 * CSRF_EXEMPT_PATHS // ['/oauth/token', '/oauth/revoke', '/oauth/introspect']
 */
export const CSRF_EXEMPT_PATHS: readonly string[] = Object.freeze([
  PATHS.token,
  PATHS.revoke,
  PATHS.introspect,
])

const AUTH_METHODS = ['client_secret_basic', 'client_secret_post']

/**
 * The metadata document.
 *
 * @example
 * metadataDocument('https://app.example.com', settings)
 */
export function metadataDocument(
  issuer: string,
  settings: OAuthServerSettings,
): Readonly<Record<string, unknown>> {
  return {
    issuer,
    token_endpoint: `${issuer}${PATHS.token}`,
    jwks_uri: `${issuer}${PATHS.jwks}`,
    revocation_endpoint: `${issuer}${PATHS.revoke}`,
    introspection_endpoint: `${issuer}${PATHS.introspect}`,
    grant_types_supported: ['client_credentials'],
    // RFC 8414 §2 requires the member; there is no authorization endpoint yet.
    response_types_supported: [],
    token_endpoint_auth_methods_supported: AUTH_METHODS,
    revocation_endpoint_auth_methods_supported: AUTH_METHODS,
    introspection_endpoint_auth_methods_supported: AUTH_METHODS,
    // operatorOnly scopes are left out: they are not for third parties to ask for.
    scopes_supported: Object.entries(settings.scopes)
      .filter(([, scope]) => !scope.operatorOnly)
      .map(([name]) => name),
  }
}
