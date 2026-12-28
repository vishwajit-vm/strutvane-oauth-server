/**
 * The formats of the server's own identifiers and secrets (RFC-0031 §5.2), and their strict
 * parsing.
 *
 * - **Client id:** `svc_` + 22 base62 characters (~131 bits). Public, not a secret.
 * - **Client secret:** `svcs_` + 43 random base62 characters (~256 bits) + a 6-character base62
 *   CRC-32 of them: the pattern of auth's personal access tokens, so a secret scanner can match a
 *   leaked one and the server can refuse a mistyped one before any database work.
 * - **Grant id, key id, token id (`jti`):** 22 base62 characters.
 *
 * Every random character comes from `node:crypto` by rejection sampling (no modulo bias).
 *
 * @module
 */
import { randomBytes } from 'node:crypto'
import { crc32 } from 'node:zlib'

const BASE62 = '0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz'

/** The client-id prefix. */
export const CLIENT_ID_PREFIX = 'svc_'

/** The client-secret prefix. */
export const CLIENT_SECRET_PREFIX = 'svcs_'

const CLIENT_ID = /^svc_[0-9A-Za-z]{22}$/
const CLIENT_SECRET = /^svcs_([0-9A-Za-z]{43})([0-9A-Za-z]{6})$/

/**
 * `length` random base62 characters.
 *
 * @example
 * randomBase62(22) // 'k3Jd9…'
 */
export function randomBase62(length: number): string {
  let out = ''
  while (out.length < length) {
    for (const byte of randomBytes(length * 2)) {
      // 248 = 4 × 62: bytes at or above it would bias the first characters.
      if (byte < 248) out += BASE62[byte % 62]
      if (out.length === length) break
    }
  }
  return out
}

/**
 * A new random identifier (grant ids, key ids, token ids): 22 base62 characters.
 *
 * @example
 * newId() // '5Qe0…'
 */
export function newId(): string {
  return randomBase62(22)
}

/**
 * A new client id.
 *
 * @example
 * newClientId() // 'svc_8fK2…'
 */
export function newClientId(): string {
  return `${CLIENT_ID_PREFIX}${randomBase62(22)}`
}

/**
 * A new client secret (shown once, stored as a keyed digest).
 *
 * @example
 * newClientSecret() // 'svcs_…'
 */
export function newClientSecret(): string {
  const body = randomBase62(43)
  return `${CLIENT_SECRET_PREFIX}${body}${checksum(body)}`
}

/**
 * Is `value` a well-formed client id?
 *
 * @example
 * isClientId('svc_0123456789abcdefghijkl') // true
 */
export function isClientId(value: string): boolean {
  return CLIENT_ID.test(value)
}

/**
 * Is `value` a well-formed client secret with a valid checksum? Checked before any lookup, so
 * junk never reaches the database or the digest.
 *
 * @example
 * isClientSecret(newClientSecret()) // true
 */
export function isClientSecret(value: string): boolean {
  const match = CLIENT_SECRET.exec(value)
  return match !== null && match[2] === checksum(match[1] ?? '')
}

/**
 * The last four characters of a secret, kept as a hint so an operator can tell two secrets apart.
 *
 * @example
 * secretHint('svcs_…abcd') // 'abcd'
 */
export function secretHint(secret: string): string {
  return secret.slice(-4)
}

/** The 6-character base62 CRC-32 of `body`. */
function checksum(body: string): string {
  let n = crc32(body)
  let out = ''
  for (let i = 0; i < 6; i++) {
    out = BASE62[n % 62] + out
    n = Math.floor(n / 62)
  }
  return out
}
