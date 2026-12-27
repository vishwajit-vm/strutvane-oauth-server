/**
 * Every sentence the OAuth server shows or sends, in one catalog (RFC-0003: messages come from
 * catalogs, never hard-coded). An app translates by passing a partial catalog over this one
 * (`messages` in `config/oauth-server.ts`).
 *
 * - `oauth.reason.<code>`: the `error_description` / problem `detail` for each reason code.
 * - `oauth.scope.<name>`: what a built-in scope lets a client do (the consent screen).
 * - `oauth.consent.*` and `oauth.page.*`: the consent screen and the error page.
 *
 * Placeholders are `{name}`; a missing parameter stays visible as `{name}`. Parameters are our own
 * validated values (parameter names, limits, scope names), never a client's raw input.
 *
 * @module
 */
import type { OAuthReason } from './errors.ts'

/** A message catalog: key → text with `{placeholders}`. */
export type MessageCatalog = Readonly<Record<string, string>>

const REASON_MESSAGES: Readonly<Record<OAuthReason, string>> = {
  oauth_invalid_config: 'The OAuth server is misconfigured: {detail}.',
  oauth_unavailable: 'The OAuth server is not available right now. The error was logged.',
  oauth_rate_limited: 'Too many requests. Wait a little and try again.',
  oauth_unsupported_media_type:
    'Send the request as a form (Content-Type: application/x-www-form-urlencoded).',
  oauth_payload_too_large: 'The request is larger than {max} bytes.',
  oauth_malformed_request: 'The request body could not be read.',
  oauth_duplicate_parameter: 'The parameter {name} was sent more than once.',
  oauth_missing_parameter: 'The parameter {name} is required.',
  oauth_invalid_parameter: 'The parameter {name} is not valid.',
  oauth_unknown_client: 'The client is unknown or no longer active.',
  oauth_client_auth_failed: 'Client authentication failed.',
  oauth_client_auth_ambiguous:
    'Authenticate the client one way only: the Authorization header or the request body.',
  oauth_public_client_not_allowed: 'A public client may not use this endpoint or grant.',
  oauth_grant_not_allowed: 'The client is not allowed to use the {grant} grant.',
  oauth_unsupported_grant_type: 'The grant type is not supported.',
  oauth_unsupported_response_type: 'Only the authorization code flow (response_type=code) is supported.',
  oauth_unsupported_response_mode: 'Only response_mode=query is supported.',
  oauth_redirect_uri_mismatch: 'The redirect_uri is not registered for this client.',
  oauth_pkce_required: 'PKCE is required: send code_challenge with code_challenge_method=S256.',
  oauth_pkce_method_unsupported: 'Only the S256 code_challenge_method is supported.',
  oauth_pkce_failed: 'The code_verifier does not match the code_challenge.',
  oauth_invalid_scope: 'The requested scope is unknown or not allowed for this client: {scope}.',
  oauth_invalid_code: 'The authorization code is invalid, expired or was issued to another client.',
  oauth_code_replayed:
    'The authorization code was already used. Tokens issued from it have been revoked.',
  oauth_invalid_refresh_token: 'The refresh token is invalid, expired or revoked.',
  oauth_refresh_token_reused:
    'The refresh token was already used. Every token of this sign-in has been revoked; sign in again.',
  oauth_access_denied: 'The user denied the request.',
  oauth_login_required: 'The user must sign in.',
  oauth_consent_required: 'The user must approve this client.',
  oauth_request_object_unsupported: 'Request objects (the request parameter) are not supported.',
  oauth_request_uri_unsupported: 'The request_uri parameter is not supported.',
  oauth_authorization_expired: 'This approval form has expired. Start the sign-in again.',
  oauth_invalid_token: 'The access token is invalid, expired or revoked.',
  oauth_insufficient_scope: 'The access token does not have the {scope} scope.',
  oauth_no_signing_key:
    'The OAuth server has no signing key yet. An administrator must run: node strut oauth:keys:rotate',
}

/** The English catalog. */
export const OAUTH_MESSAGES_EN: MessageCatalog = Object.freeze({
  ...Object.fromEntries(
    Object.entries(REASON_MESSAGES).map(([reason, text]) => [`oauth.reason.${reason}`, text]),
  ),
  'oauth.scope.openid': 'Confirm who you are (your account id)',
  'oauth.scope.profile': 'See your basic profile (name, picture)',
  'oauth.scope.email': 'See your email address',
  'oauth.scope.offline_access': 'Stay connected when you are not using it',
  'oauth.consent.title': 'Allow {client} to use your account?',
  'oauth.consent.intro': '{client} is asking to:',
  'oauth.consent.no_scopes': 'Confirm that it is you. It gets no other access.',
  'oauth.consent.redirect': 'After you decide, you go back to {host}.',
  'oauth.consent.approve': 'Allow',
  'oauth.consent.deny': 'Deny',
  'oauth.page.error_title': 'This sign-in request is not valid',
  'oauth.page.error_hint':
    'Go back to the app you came from and try again. If it keeps happening, tell its developers.',
})

/**
 * Fill a message's `{placeholders}` from `catalog`, falling back to English, then to the key.
 *
 * @example
 * formatMessage('oauth.reason.oauth_payload_too_large', { max: 4096 })
 * // 'The request is larger than 4096 bytes.'
 */
export function formatMessage(
  key: string,
  params: Readonly<Record<string, string | number>> = {},
  catalog: MessageCatalog = OAUTH_MESSAGES_EN,
): string {
  const template =
    (Object.hasOwn(catalog, key) ? catalog[key] : undefined) ??
    (Object.hasOwn(OAUTH_MESSAGES_EN, key) ? OAUTH_MESSAGES_EN[key] : undefined) ??
    key
  return template.replace(/\{([A-Za-z0-9_]+)\}/g, (whole, name: string) =>
    Object.hasOwn(params, name) ? String(params[name]) : whole,
  )
}
