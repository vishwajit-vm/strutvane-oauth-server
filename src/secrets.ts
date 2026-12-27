/**
 * Making, hashing and comparing the server's secrets: access and refresh tokens, authorization
 * codes and client secrets.
 *
 * - **Made from 32 random bytes** (`node:crypto`), base64url, behind a short type prefix
 *   (`sv_at_`, `sv_rt_`, `sv_ac_`, `sv_cs_`), so a leaked one is recognisable by secret scanners
 *   and can never be confused with another kind.
 * - **Hashed at rest with SHA-256.** These are 256-bit random values the server made, not
 *   passwords: nobody can guess one from its hash, so a slow password hash would add cost without
 *   adding safety. The table keeps only the hash; the value is shown once and is gone.
 * - **Compared in constant time** where a value is checked against a stored one (client secrets,
 *   PKCE): `timingSafeEqual` over equal-length digests, so the time taken says nothing about how
 *   much matched. Lookups by hash are index lookups on a digest an attacker can't steer.
 *
 * @module
 */
import { createHash, randomBytes, timingSafeEqual } from 'node:crypto'

/** The prefixes of each kind of secret. */
export const PREFIXES = Object.freeze({
  accessToken: 'sv_at_',
  refreshToken: 'sv_rt_',
  authCode: 'sv_ac_',
  clientSecret: 'sv_cs_',
} as const)

/**
 * A kind of secret.
 *
 * @example
 * const kind: SecretKind = 'refreshToken'
 */
export type SecretKind = keyof typeof PREFIXES

/** The longest secret any endpoint accepts (longer input is refused before hashing). */
export const MAX_SECRET_LENGTH = 256

/**
 * A new secret of `kind`: its prefix and 32 random bytes in base64url (49 to 50 characters).
 *
 * @example
 * newSecret('accessToken') // 'sv_at_Qm9…'
 */
export function newSecret(kind: SecretKind): string {
  return `${PREFIXES[kind]}${randomBytes(32).toString('base64url')}`
}

/**
 * A new public identifier (client ids, token families): 16 random bytes in hex.
 *
 * @example
 * newId() // '9f86d081884c7d659a2feaa0c55ad015'
 */
export function newId(): string {
  return randomBytes(16).toString('hex')
}

/**
 * The SHA-256 digest of `value`, in hex (what the tables store).
 *
 * @example
 * hashSecret('sv_at_…') // '64 hex characters'
 */
export function hashSecret(value: string): string {
  return createHash('sha256').update(value, 'utf8').digest('hex')
}

/**
 * Does `value` hash to `storedHash`? Constant-time over the digests. A missing stored hash (an
 * unknown client) still runs the same work against a fixed digest, so "no such client" and "wrong
 * secret" take the same time.
 *
 * @example
 * if (!secretMatches(given, client.secretHash)) throw new OAuthError('oauth_client_auth_failed')
 */
export function secretMatches(value: string, storedHash: string | undefined): boolean {
  const given = createHash('sha256').update(value, 'utf8').digest()
  const stored =
    storedHash !== undefined && /^[0-9a-f]{64}$/.test(storedHash)
      ? Buffer.from(storedHash, 'hex')
      : DUMMY_DIGEST
  const same = timingSafeEqual(given, stored)
  return same && storedHash !== undefined && stored !== DUMMY_DIGEST
}

/**
 * Constant-time equality of two strings of possibly different lengths: both are hashed first, so
 * neither the length nor the content leaks through timing.
 *
 * @example
 * constantTimeEqual(expectedChallenge, computedChallenge)
 */
export function constantTimeEqual(a: string, b: string): boolean {
  const left = createHash('sha256').update(a, 'utf8').digest()
  const right = createHash('sha256').update(b, 'utf8').digest()
  return timingSafeEqual(left, right) && a.length === b.length
}

/** Compared against when there is no stored hash (see {@link secretMatches}). */
const DUMMY_DIGEST: Buffer = createHash('sha256').update('strutvane-oauth-no-client').digest()

/**
 * Does `value` look like a secret of `kind` (prefix, length, alphabet)? A cheap shape check that
 * keeps junk out of the database lookups and the logs.
 *
 * @example
 * looksLike('sv_rt_abc', 'refreshToken') // false (too short)
 */
export function looksLike(value: string, kind: SecretKind): boolean {
  const prefix = PREFIXES[kind]
  return (
    value.length <= MAX_SECRET_LENGTH &&
    value.startsWith(prefix) &&
    /^[A-Za-z0-9_-]{43}$/.test(value.slice(prefix.length))
  )
}
