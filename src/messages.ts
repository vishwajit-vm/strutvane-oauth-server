/**
 * Every sentence the OAuth server sends, in one catalog (RFC-0003: messages come from catalogs,
 * never hard-coded). An app overrides or translates entries with `messages` in
 * `config/oauth-server.ts`; protocol `error_description`s stay short English sentences by default
 * because clients log them (RFC-0031 §10.3).
 *
 * Keys are `oauth.reason.<code>`, one per reason code. Placeholders are `{name}`; a missing
 * parameter stays visible as `{name}`. Parameters are our own validated values (parameter names,
 * limits, scope names), never a client's raw input.
 *
 * @module
 */
import type { OAuthReason } from './errors.ts'

/** A message catalog: key → text with `{placeholders}`. */
export type MessageCatalog = Readonly<Record<string, string>>

const REASON_MESSAGES: Readonly<Record<OAuthReason, string>> = {
  oauth_invalid_config: 'The OAuth server is misconfigured: {detail}.',
  oauth_invalid_scope_map: 'The OAuth scope map is not valid: {detail}.',
  oauth_signing_key_missing:
    'The OAuth server has no current signing key. An administrator must run: node strut oauth:keys:rotate',
  oauth_signing_key_invalid:
    'A stored OAuth signing key failed its integrity check. An administrator must run: node strut oauth:keys:rotate --emergency',
  oauth_server_error: 'Something went wrong on the server. Try again later.',
  oauth_unavailable: 'The OAuth server is not available right now. The error was logged.',
  oauth_rate_limited: 'Too many requests. Wait a little and try again.',
  oauth_unsupported_media_type:
    'Send the request as a form (Content-Type: application/x-www-form-urlencoded).',
  oauth_payload_too_large: 'The request is larger than {max} bytes.',
  oauth_malformed_request: 'The request body could not be read.',
  oauth_duplicate_parameter: 'The parameter {name} was sent more than once.',
  oauth_missing_parameter: 'The parameter {name} is required.',
  oauth_invalid_parameter: 'The parameter {name} is not valid.',
  oauth_method_not_allowed: 'This endpoint does not accept the {method} method.',
  oauth_client_auth_failed: 'Client authentication failed.',
  oauth_client_auth_ambiguous:
    'Authenticate the client one way only: the Authorization header or the request body.',
  oauth_grant_not_allowed: 'The client is not allowed to use the {grant} grant.',
  oauth_introspection_not_allowed: 'The client is not allowed to introspect tokens.',
  oauth_unsupported_grant_type: 'The grant type is not supported.',
  oauth_invalid_scope: 'The requested scope is unknown or not allowed for this client: {scope}.',
  oauth_invalid_token: 'The access token is not valid.',
  oauth_insufficient_scope: 'The access token does not have the {scope} scope.',
}

/** The English catalog. */
export const OAUTH_MESSAGES_EN: MessageCatalog = Object.freeze(
  Object.fromEntries(
    Object.entries(REASON_MESSAGES).map(([reason, text]) => [`oauth.reason.${reason}`, text]),
  ),
)

/**
 * Fill a message's `{placeholders}` from `catalog`, falling back to English, then to the key.
 *
 * @example
 * formatMessage('oauth.reason.oauth_payload_too_large', { max: 16384 })
 * // 'The request is larger than 16384 bytes.'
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
