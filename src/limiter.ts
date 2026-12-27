/**
 * Rate limits for the protocol endpoints (RFC-0031 §10.1), on the framework's
 * `RateLimitStoreToken` store: the counters the `throttle` middleware uses, shared across servers
 * when the app binds a shared store (Redis), in memory otherwise.
 *
 * - **Per authenticated client** for token, revocation and introspection, counted **after** the
 *   client authenticated (so nobody can exhaust another client's budget by sending its id).
 * - **Failed client authentications per address**, checked before authenticating and counted after
 *   a failure, so guessing secrets is slowed regardless of which client is tried.
 * - **Addresses** come from `clientAddress` (the socket peer, unless the app trusts a proxy); an
 *   unknown address shares one bucket (fail closed), and IPv6 is counted per `/64`.
 * - The counter is incremented **before** it is compared, so a parallel burst can't all pass.
 *
 * @module
 */
import type { CacheStore } from '@strutvane/framework'
import { OAuthError } from './errors.ts'
import type { RateLimitSettings } from './settings.ts'

/** Every limit is per minute. */
const WINDOW_SECONDS = 60

/**
 * A limited kind of request.
 *
 * @example
 * const kind: LimitKind = 'introspect'
 */
export type LimitKind = 'token' | 'revoke' | 'introspect'

/**
 * The limiter.
 *
 * @example
 * await limiter.client('token', client.clientId)
 */
export interface OAuthLimiter {
  /** Count one request of an authenticated client. @throws OAuthError `oauth_rate_limited`. */
  client(kind: LimitKind, clientId: string): Promise<void>
  /** Refuse an address that has failed too often. @throws OAuthError `oauth_rate_limited`. */
  checkFailures(address: string | undefined): Promise<void>
  /** Count one failed client authentication from an address. */
  failure(address: string | undefined): Promise<void>
}

/**
 * The bucket key of an address: IPv4 as is, IPv6 by its `/64`, unknown as one shared bucket.
 *
 * @example
 * addressBucket('2001:db8:1:2:3:4:5:6') // '2001:db8:1:2::/64'
 */
export function addressBucket(address: string | undefined): string {
  if (address === undefined || address === '') return 'unknown'
  const plain = address.replace(/^\[|\]$/g, '').replace(/%.*$/, '')
  if (!plain.includes(':')) return /^[0-9.]{7,15}$/.test(plain) ? plain : 'unknown'
  const mapped = /^::ffff:(\d{1,3}(?:\.\d{1,3}){3})$/i.exec(plain)
  if (mapped?.[1] !== undefined) return mapped[1]
  const expanded = expandIpv6(plain)
  return expanded === undefined ? 'unknown' : `${expanded.slice(0, 4).join(':')}::/64`
}

function expandIpv6(address: string): string[] | undefined {
  if (!/^[0-9a-fA-F:]{2,39}$/.test(address)) return undefined
  const halves = address.split('::')
  if (halves.length > 2) return undefined
  const head = halves[0] === '' || halves[0] === undefined ? [] : halves[0].split(':')
  const tail =
    halves.length === 2 && halves[1] !== '' && halves[1] !== undefined ? halves[1].split(':') : []
  const missing = 8 - head.length - tail.length
  if (halves.length === 1 ? missing !== 0 : missing < 1) return undefined
  const groups = [...head, ...Array<string>(halves.length === 2 ? missing : 0).fill('0'), ...tail]
  if (groups.some((group) => !/^[0-9a-fA-F]{1,4}$/.test(group))) return undefined
  return groups.map((group) => group.toLowerCase().replace(/^0+(?=.)/, ''))
}

/**
 * A limiter over `budgets`, counted in `store`.
 *
 * @example
 * const limiter = createLimiter(() => app.make(RateLimitStoreToken), settings.rateLimits)
 */
export function createLimiter(store: () => CacheStore, budgets: RateLimitSettings): OAuthLimiter {
  const over = async (bucket: string): Promise<never> => {
    const ttl = await store().ttl(bucket)
    throw new OAuthError('oauth_rate_limited', {
      retryAfter: Math.max(1, Math.ceil(ttl ?? WINDOW_SECONDS)),
    })
  }
  return {
    async client(kind, clientId) {
      const bucket = `oauth-server:${kind}:client:${clientId}`
      const count = await store().increment(bucket, 1, WINDOW_SECONDS)
      if (count > budgets[kind]) await over(bucket)
    },
    async checkFailures(address) {
      const bucket = `oauth-server:auth-failures:${addressBucket(address)}`
      const count = Number((await store().get(bucket)) ?? 0)
      if (Number.isFinite(count) && count >= budgets.tokenFailures) await over(bucket)
    },
    async failure(address) {
      await store().increment(
        `oauth-server:auth-failures:${addressBucket(address)}`,
        1,
        WINDOW_SECONDS,
      )
    },
  }
}
