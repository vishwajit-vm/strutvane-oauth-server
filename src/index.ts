/**
 * `@strutvane/oauth-server`: an OAuth 2.1 authorization server for Strutvane apps, the Laravel
 * Passport equivalent (RFC-0031). This release is milestone A: the client credentials grant,
 * signed JWT access tokens (RFC 9068), JWKS, discovery (RFC 8414), revocation (RFC 7009) and
 * introspection (RFC 7662).
 *
 * The provider is at `@strutvane/oauth-server/provider` and the installer at
 * `@strutvane/oauth-server/installer`; this entry holds what app code uses.
 *
 * @example
 * import { OAuthServerToken } from '@strutvane/oauth-server'
 * const verified = await app.make(OAuthServerToken).verifyAccessToken(jwt)
 *
 * @module
 */
export { ACCESS_TOKEN_TYP, type AccessTokenClaims, isAccessTokenTyp } from './access-token.ts'
export {
  CLIENT_ID_PREFIX,
  CLIENT_SECRET_PREFIX,
  isClientId,
  isClientSecret,
} from './credentials.ts'
export {
  isOAuthError,
  OAUTH_REASONS,
  OAuthError,
  type OAuthErrorCode,
  type OAuthReason,
} from './errors.ts'
export { OAUTH_EVENTS, type OAuthEvent, type OAuthEventPayload } from './events.ts'
export { CSRF_EXEMPT_PATHS, PATHS } from './http/discovery.ts'
export { type MessageCatalog, OAUTH_MESSAGES_EN } from './messages.ts'
export { ceilingOf, PROTECTED_RESOURCES } from './scopes.ts'
export {
  CONFIG_KEY,
  type KeySettings,
  type OAuthServerSettings,
  type RateLimitSettings,
  resolveSettings,
  type ScopeSettings,
} from './settings.ts'
export {
  type OAuthServer,
  OAuthServerToken,
  type PurgeCounts,
  toVerifiedAccessToken,
  type VerifiedAccessToken,
} from './tokens.ts'
