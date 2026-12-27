/**
 * Proof Key for Code Exchange (RFC 7636), the way OAuth 2.1 and RFC 9700 §2.1.1 want it:
 * **mandatory for every client** (confidential ones too: it also stops code injection) and
 * **`S256` only**. `plain` is refused, and so is a request that leaves the method out, because the
 * RFC's default for a missing method is `plain`: accepting it would be a silent downgrade.
 *
 * @module
 */
import { createHash } from 'node:crypto'
import { OAuthError } from './errors.ts'
import { constantTimeEqual } from './secrets.ts'

/** RFC 7636 §4.1: 43 to 128 unreserved characters. A challenge (§4.2, S256) is exactly 43. */
const VERIFIER = /^[A-Za-z0-9._~-]{43,128}$/
const CHALLENGE = /^[A-Za-z0-9_-]{43}$/

/**
 * Check the authorization request's PKCE parameters and return the challenge to store.
 *
 * @throws OAuthError `oauth_pkce_required` (no challenge), `oauth_pkce_method_unsupported` (a
 *   method other than S256, or none), `oauth_invalid_parameter` (a malformed challenge).
 * @example
 * const challenge = checkChallenge(query.get('code_challenge'), query.get('code_challenge_method'))
 */
export function checkChallenge(challenge: string | undefined, method: string | undefined): string {
  if (challenge === undefined || challenge === '') throw new OAuthError('oauth_pkce_required')
  if (method !== 'S256') throw new OAuthError('oauth_pkce_method_unsupported')
  if (!CHALLENGE.test(challenge))
    throw new OAuthError('oauth_invalid_parameter', { params: { name: 'code_challenge' } })
  return challenge
}

/**
 * The S256 challenge of a verifier: `BASE64URL(SHA256(ASCII(verifier)))`.
 *
 * @example
 * s256('dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk') // 'E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM'
 */
export function s256(verifier: string): string {
  return createHash('sha256').update(verifier, 'ascii').digest('base64url')
}

/**
 * Does `verifier` prove the stored `challenge`? A malformed verifier never matches; the comparison
 * is constant-time.
 *
 * @throws OAuthError `oauth_missing_parameter` (no verifier), `oauth_pkce_failed` (no match).
 * @example
 * verifyChallenge(body.code_verifier, code.challenge)
 */
export function verifyChallenge(verifier: string | undefined, challenge: string): void {
  if (verifier === undefined || verifier === '')
    throw new OAuthError('oauth_missing_parameter', { params: { name: 'code_verifier' } })
  if (!VERIFIER.test(verifier) || !constantTimeEqual(s256(verifier), challenge))
    throw new OAuthError('oauth_pkce_failed')
}
