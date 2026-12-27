/**
 * Access tokens: signed JWTs in the RFC 9068 profile (`typ: at+jwt`), ES256 (RFC-0031 §5.4).
 *
 * **Claims:** `iss`, `sub`, `aud`, `client_id`, `scope`, `iat`, `nbf`, `exp`, `jti`, `gid` (the
 * grant id) and `tenant` when the grant is bound to one. No personal data: anyone who holds a JWT
 * can read it.
 *
 * **Verification, in order** (T-07, T-08), before the grant and denylist checks the server adds:
 * 1. the token is at most 4 KiB and has three parts;
 * 2. the header `typ` is `at+jwt` or `application/at+jwt` (case-insensitive), so an ID token can
 *    never pass as an access token;
 * 3. the header `kid` names a published key; `jku`, `x5u`, `jwk` and `x5c` are never fetched or
 *    trusted, and a token that carries them is refused;
 * 4. **the key decides the algorithm**: the header `alg` must equal the key's, so `none`, `HS*` and
 *    algorithm confusion fail;
 * 5. the signature, then `iss` and `aud` exactly, and `exp` / `nbf` with 30 seconds of leeway;
 * 6. every claim the server relies on is present and well-formed.
 *
 * Every failure is the same `null` to the caller: expired and forged look alike from outside.
 *
 * @module
 */
import { decodeProtectedHeader, jwtVerify, SignJWT } from 'jose'
import { newId } from './credentials.ts'
import type { KeyRing } from './keys/key-ring.ts'

/** The longest token accepted (RFC-0031 §5.1). */
export const MAX_TOKEN_LENGTH = 4_096

/** The JWT `typ` of an access token (RFC 9068 §2.1). */
export const ACCESS_TOKEN_TYP = 'at+jwt'

/** Header members that would point at a key elsewhere: refused, never fetched. */
const REMOTE_KEY_HEADERS = ['jku', 'x5u', 'jwk', 'x5c']

const ID = /^[0-9A-Za-z]{22}$/

/**
 * The verified claims of an access token.
 *
 * @example
 * const claims = await verifyAccessToken(jwt, options)
 */
export interface AccessTokenClaims {
  readonly iss: string
  readonly sub: string
  readonly aud: string
  readonly clientId: string
  readonly scopes: readonly string[]
  readonly iat: number
  readonly nbf: number
  readonly exp: number
  readonly jti: string
  readonly gid: string
  readonly tenant: string | undefined
}

/**
 * What a new access token says.
 *
 * @example
 * const input: NewAccessToken = { sub: 'oauth-client:svc_…', clientId: 'svc_…', scopes: ['invoices:read'], gid, tenant: undefined }
 */
export interface NewAccessToken {
  readonly sub: string
  readonly clientId: string
  readonly scopes: readonly string[]
  readonly gid: string
  readonly tenant: string | undefined
}

/**
 * Sign an access token with the key that signs now.
 *
 * @throws OAuthError `oauth_signing_key_missing` when there is no signing key.
 * @example
 * const { token, claims } = await signAccessToken(input, { ring, issuer, audience, ttlSeconds: 600, now })
 */
export async function signAccessToken(
  input: NewAccessToken,
  options: {
    readonly ring: KeyRing
    readonly issuer: string
    readonly audience: string
    readonly ttlSeconds: number
    readonly now: number
  },
): Promise<{ readonly token: string; readonly claims: AccessTokenClaims }> {
  const key = await options.ring.signingKey(options.now)
  const iat = Math.floor(options.now / 1000)
  const claims: AccessTokenClaims = {
    iss: options.issuer,
    sub: input.sub,
    aud: options.audience,
    clientId: input.clientId,
    scopes: input.scopes,
    iat,
    nbf: iat,
    exp: iat + options.ttlSeconds,
    jti: newId(),
    gid: input.gid,
    tenant: input.tenant,
  }
  const token = await new SignJWT({
    client_id: claims.clientId,
    scope: claims.scopes.join(' '),
    gid: claims.gid,
    ...(claims.tenant === undefined ? {} : { tenant: claims.tenant }),
  })
    .setProtectedHeader({ alg: key.alg, kid: key.kid, typ: ACCESS_TOKEN_TYP })
    .setIssuer(claims.iss)
    .setSubject(claims.sub)
    .setAudience(claims.aud)
    .setIssuedAt(claims.iat)
    .setNotBefore(claims.nbf)
    .setExpirationTime(claims.exp)
    .setJti(claims.jti)
    .sign(key.privateKey)
  return { token, claims }
}

/**
 * Verify an access token's form, signature and claims (see the module docs). `null` for anything
 * that fails, with the reason passed to `onReject` for the audit (never the token).
 *
 * @example
 * const claims = await verifyAccessToken(jwt, { ring, issuer, audience, now, onReject: (reason) => audit(reason) })
 */
export async function verifyAccessToken(
  token: string,
  options: {
    readonly ring: KeyRing
    readonly issuer: string
    readonly audience: string
    readonly now: number
    readonly onReject?: (reason: string) => void
  },
): Promise<AccessTokenClaims | null> {
  const reject = (reason: string): null => {
    options.onReject?.(reason)
    return null
  }
  if (
    token.length > MAX_TOKEN_LENGTH ||
    !/^[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+$/.test(token)
  )
    return reject('malformed')
  let header: Readonly<Record<string, unknown>>
  try {
    header = decodeProtectedHeader(token) as Readonly<Record<string, unknown>>
  } catch {
    return reject('malformed')
  }
  if (!isAccessTokenTyp(header['typ'])) return reject('wrong_type')
  if (REMOTE_KEY_HEADERS.some((name) => Object.hasOwn(header, name)))
    return reject('remote_key_header')
  const kid = header['kid']
  if (typeof kid !== 'string' || kid.length > 128) return reject('unknown_key')
  const key = await options.ring.find(kid, options.now)
  if (key === undefined) return reject('unknown_key')
  if (header['alg'] !== key.alg) return reject('wrong_algorithm')
  let payload: Readonly<Record<string, unknown>>
  try {
    const verified = await jwtVerify(token, key.publicKey, {
      algorithms: [key.alg],
      issuer: options.issuer,
      audience: options.audience,
      clockTolerance: 30,
      currentDate: new Date(options.now),
    })
    payload = verified.payload as Readonly<Record<string, unknown>>
  } catch {
    return reject('invalid')
  }
  const claims = claimsOf(payload, options.audience)
  return claims ?? reject('missing_claims')
}

/**
 * Is this header `typ` an access token's? (RFC 9068 §4: `at+jwt`, or with the `application/`
 * prefix, compared case-insensitively.)
 *
 * @example
 * isAccessTokenTyp('application/AT+JWT') // true
 */
export function isAccessTokenTyp(typ: unknown): boolean {
  if (typeof typ !== 'string') return false
  const lower = typ.toLowerCase()
  return lower === ACCESS_TOKEN_TYP || lower === `application/${ACCESS_TOKEN_TYP}`
}

function claimsOf(
  payload: Readonly<Record<string, unknown>>,
  audience: string,
): AccessTokenClaims | undefined {
  const { iss, sub, aud, client_id, scope, iat, nbf, exp, jti, gid, tenant } = payload
  const audOk = aud === audience || (Array.isArray(aud) && aud.length === 1 && aud[0] === audience)
  if (
    typeof iss !== 'string' ||
    typeof sub !== 'string' ||
    !audOk ||
    typeof client_id !== 'string' ||
    typeof scope !== 'string' ||
    !isSeconds(iat) ||
    !isSeconds(nbf) ||
    !isSeconds(exp) ||
    typeof jti !== 'string' ||
    !ID.test(jti) ||
    typeof gid !== 'string' ||
    !ID.test(gid) ||
    (tenant !== undefined && typeof tenant !== 'string')
  )
    return undefined
  return {
    iss,
    sub,
    aud: audience,
    clientId: client_id,
    scopes: scope === '' ? [] : scope.split(' '),
    iat,
    nbf,
    exp,
    jti,
    gid,
    tenant: typeof tenant === 'string' ? tenant : undefined,
  }
}

function isSeconds(value: unknown): value is number {
  return typeof value === 'number' && Number.isInteger(value) && value >= 0
}
