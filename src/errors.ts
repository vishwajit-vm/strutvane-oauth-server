/**
 * The OAuth server's error model.
 *
 * Two vocabularies meet here, and each answer carries both:
 *
 * - **The protocol's `error` codes** (RFC 6749 §4.1.2.1 and §5.2, RFC 6750 §3.1, OpenID Connect
 *   Core §3.1.2.6): `invalid_request`, `invalid_grant`… OAuth clients branch on these, so they are
 *   exactly the registered values.
 * - **Strutvane's stable `code`** (RFC-0003): a lowercase `oauth_*` code per *reason*, so a
 *   developer (and the catalog) can tell `oauth_pkce_required` from `oauth_redirect_uri_mismatch`,
 *   which the protocol lumps together as `invalid_request`.
 *
 * Messages come from the catalog (`messages.ts`) and are built from our own validated values only:
 * they never echo a token, a code, a secret, a verifier or a client's raw input.
 *
 * @module
 */

/**
 * The registered OAuth / OpenID Connect error codes this server answers with.
 *
 * @example
 * const error: OAuthErrorCode = 'invalid_grant'
 */
export type OAuthErrorCode =
  | 'invalid_request'
  | 'invalid_client'
  | 'invalid_grant'
  | 'unauthorized_client'
  | 'unsupported_grant_type'
  | 'unsupported_response_type'
  | 'invalid_scope'
  | 'access_denied'
  | 'server_error'
  | 'temporarily_unavailable'
  | 'login_required'
  | 'consent_required'
  | 'request_not_supported'
  | 'request_uri_not_supported'
  | 'invalid_token'
  | 'insufficient_scope'

/**
 * Every reason the server refuses something, as a stable Strutvane code, with the protocol error
 * and HTTP status it maps to.
 *
 * @example
 * REASONS.oauth_pkce_required // { error: 'invalid_request', status: 400 }
 */
export const REASONS = Object.freeze({
  oauth_invalid_config: { error: 'server_error', status: 500 },
  oauth_unavailable: { error: 'temporarily_unavailable', status: 503 },
  oauth_rate_limited: { error: 'temporarily_unavailable', status: 429 },
  oauth_unsupported_media_type: { error: 'invalid_request', status: 415 },
  oauth_payload_too_large: { error: 'invalid_request', status: 413 },
  oauth_malformed_request: { error: 'invalid_request', status: 400 },
  oauth_duplicate_parameter: { error: 'invalid_request', status: 400 },
  oauth_missing_parameter: { error: 'invalid_request', status: 400 },
  oauth_invalid_parameter: { error: 'invalid_request', status: 400 },
  oauth_unknown_client: { error: 'invalid_client', status: 401 },
  oauth_client_auth_failed: { error: 'invalid_client', status: 401 },
  oauth_client_auth_ambiguous: { error: 'invalid_request', status: 400 },
  oauth_public_client_not_allowed: { error: 'unauthorized_client', status: 400 },
  oauth_grant_not_allowed: { error: 'unauthorized_client', status: 400 },
  oauth_unsupported_grant_type: { error: 'unsupported_grant_type', status: 400 },
  oauth_unsupported_response_type: { error: 'unsupported_response_type', status: 400 },
  oauth_unsupported_response_mode: { error: 'invalid_request', status: 400 },
  oauth_redirect_uri_mismatch: { error: 'invalid_request', status: 400 },
  oauth_pkce_required: { error: 'invalid_request', status: 400 },
  oauth_pkce_method_unsupported: { error: 'invalid_request', status: 400 },
  oauth_pkce_failed: { error: 'invalid_grant', status: 400 },
  oauth_invalid_scope: { error: 'invalid_scope', status: 400 },
  oauth_invalid_code: { error: 'invalid_grant', status: 400 },
  oauth_code_replayed: { error: 'invalid_grant', status: 400 },
  oauth_invalid_refresh_token: { error: 'invalid_grant', status: 400 },
  oauth_refresh_token_reused: { error: 'invalid_grant', status: 400 },
  oauth_access_denied: { error: 'access_denied', status: 403 },
  oauth_login_required: { error: 'login_required', status: 401 },
  oauth_consent_required: { error: 'consent_required', status: 403 },
  oauth_request_object_unsupported: { error: 'request_not_supported', status: 400 },
  oauth_request_uri_unsupported: { error: 'request_uri_not_supported', status: 400 },
  oauth_authorization_expired: { error: 'invalid_request', status: 400 },
  oauth_invalid_token: { error: 'invalid_token', status: 401 },
  oauth_insufficient_scope: { error: 'insufficient_scope', status: 403 },
  oauth_no_signing_key: { error: 'server_error', status: 500 },
} as const satisfies Readonly<
  Record<string, { readonly error: OAuthErrorCode; readonly status: number }>
>)

/**
 * A stable Strutvane reason code.
 *
 * @example
 * const reason: OAuthReason = 'oauth_refresh_token_reused'
 */
export type OAuthReason = keyof typeof REASONS

/** Every reason, for exhaustiveness tests and the docs. */
export const OAUTH_REASONS: readonly OAuthReason[] = Object.freeze(
  Object.keys(REASONS) as OAuthReason[],
)

/**
 * The short RFC 9457 `title` per protocol error.
 *
 * @example
 * ERROR_TITLES.invalid_grant // 'Invalid grant'
 */
export const ERROR_TITLES: Readonly<Record<OAuthErrorCode, string>> = Object.freeze({
  invalid_request: 'Invalid request',
  invalid_client: 'Client authentication failed',
  invalid_grant: 'Invalid grant',
  unauthorized_client: 'Client not allowed',
  unsupported_grant_type: 'Unsupported grant type',
  unsupported_response_type: 'Unsupported response type',
  invalid_scope: 'Invalid scope',
  access_denied: 'Access denied',
  server_error: 'Server error',
  temporarily_unavailable: 'Temporarily unavailable',
  login_required: 'Sign-in required',
  consent_required: 'Consent required',
  request_not_supported: 'Request objects not supported',
  request_uri_not_supported: 'Request URIs not supported',
  invalid_token: 'Invalid token',
  insufficient_scope: 'Insufficient scope',
})

/**
 * A refusal the server raises on purpose: a reason, catalog parameters (names and limits only)
 * and, for rate limits, the seconds to wait.
 *
 * @example
 * throw new OAuthError('oauth_missing_parameter', { params: { name: 'code_verifier' } })
 */
export class OAuthError extends Error {
  override readonly name = 'OAuthError'
  /** The stable Strutvane code. */
  readonly reason: OAuthReason
  /** Catalog parameters for the description (parameter names, limits, scope names). */
  readonly params: Readonly<Record<string, string | number>>
  /** For `oauth_rate_limited`: seconds to wait (`Retry-After`). */
  readonly retryAfter: number | undefined

  constructor(
    reason: OAuthReason,
    options: {
      readonly params?: Readonly<Record<string, string | number>>
      readonly retryAfter?: number
      /** A developer-facing message (logs, boot errors); never sent to clients. */
      readonly message?: string
      readonly cause?: unknown
    } = {},
  ) {
    super(
      options.message ?? reason,
      options.cause === undefined ? undefined : { cause: options.cause },
    )
    this.reason = reason
    this.params = options.params ?? {}
    this.retryAfter = options.retryAfter
  }

  /** The protocol error code. */
  get error(): OAuthErrorCode {
    return REASONS[this.reason].error
  }

  /** The HTTP status. */
  get status(): number {
    return REASONS[this.reason].status
  }
}

/**
 * Is `value` an {@link OAuthError}?
 *
 * @example
 * if (isOAuthError(error)) return oauthErrorResponse(error, catalog)
 */
export function isOAuthError(value: unknown): value is OAuthError {
  return value instanceof OAuthError
}

/**
 * A configuration error, raised at boot with the setting named.
 *
 * @example
 * throw configError('issuer must be an https URL')
 */
export function configError(detail: string): OAuthError {
  return new OAuthError('oauth_invalid_config', {
    params: { detail },
    message: `config/oauth-server.ts: ${detail}`,
  })
}

/**
 * A short, log-safe description of any thrown value: its name and code, never its message (a
 * database error can quote a statement's values, which here include token hashes).
 *
 * @example
 * errorFields(new TypeError('x')) // { error: 'TypeError', code: null }
 */
export function errorFields(error: unknown): {
  readonly error: string
  readonly code: string | null
} {
  const code = (error as { readonly code?: unknown } | null)?.code
  return {
    error: error instanceof Error ? error.name.slice(0, 64) : typeof error,
    code: typeof code === 'string' ? code.slice(0, 64) : null,
  }
}
