/**
 * Rate limits for the protocol endpoints (RFC-0031 §10.1), on the framework's
 * `RateLimitStoreToken` store: the counters the `throttle` middleware uses, shared across servers
 * when the app binds a shared store (Redis), in memory otherwise.
 *
 * - **Per authenticated client** for token, revocation and introspection, counted **after** the
 *   client authenticated (so nobody can exhaust another client's budget by sending its id).
 * - **Failed client authentications per (address, client id)**, and a ten times larger budget per
 *   address as a whole. Keying on the claimed client id means someone sharing an address with
 *   legitimate clients (behind a proxy or NAT) can only block a client whose id they know, while
 *   the address-wide budget still stops spraying many ids. Every attempt is counted before the
 *   credentials are checked and taken back when they are right.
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
 * The failed-authentication budget of an address as a whole, as a multiple of the per-client
 * budget: high enough that clients sharing an address (a proxy, NAT) can't be locked out by
 * someone who doesn't know their ids, low enough to stop spraying many ids.
 */
export const ADDRESS_FACTOR = 10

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
  /**
   * Count one client-authentication attempt for `clientId` from `address`, before checking the
   * credentials. Refuses once the pair, or the address as a whole, is over its budget.
   * @throws OAuthError `oauth_rate_limited`.
   */
  attempt(address: string | undefined, clientId: string): Promise<void>
  /** Take back an attempt that authenticated (only failures count toward the limits). */
  succeeded(address: string | undefined, clientId: string): Promise<void>
  /**
   * Count a failure that named no well-formed client (malformed credentials) against the address.
   * @throws OAuthError `oauth_rate_limited` once the address is over its budget.
   */
  anonymousFailure(address: string | undefined): Promise<void>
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
  const pairBucket = (address: string | undefined, clientId: string): string =>
    `oauth-server:auth-failures:${addressBucket(address)}:${clientId}`
  const addressKey = (address: string | undefined): string =>
    `oauth-server:auth-failures:${addressBucket(address)}`
  const addressBudget = budgets.tokenFailures * ADDRESS_FACTOR
  return {
    async client(kind, clientId) {
      const bucket = `oauth-server:${kind}:client:${clientId}`
      const count = await store().increment(bucket, 1, WINDOW_SECONDS)
      if (count > budgets[kind]) await over(bucket)
    },
    async attempt(address, clientId) {
      // Incremented before the comparison, so a parallel burst can't all pass; a success takes
      // its attempt back (succeeded), so only failures use up the budget.
      const pair = pairBucket(address, clientId)
      const wide = addressKey(address)
      const pairCount = await store().increment(pair, 1, WINDOW_SECONDS)
      const wideCount = await store().increment(wide, 1, WINDOW_SECONDS)
      if (pairCount > budgets.tokenFailures) await over(pair)
      if (wideCount > addressBudget) await over(wide)
    },
    async succeeded(address, clientId) {
      await store().increment(pairBucket(address, clientId), -1, WINDOW_SECONDS)
      await store().increment(addressKey(address), -1, WINDOW_SECONDS)
    },
    async anonymousFailure(address) {
      const wide = addressKey(address)
      if ((await store().increment(wide, 1, WINDOW_SECONDS)) > addressBudget) await over(wide)
    },
  }
}
