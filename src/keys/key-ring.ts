/**
 * The loaded signing keys (RFC-0031 §7): generation, the integrity check on load, the signing key,
 * the verify set and the published JWKS, cached for a short while.
 *
 * **Integrity on load (T-19).** For each row: the sealed private JWK must open under its own
 * `kid` and `alg` (`sealer.ts`), the public JWK must be exactly the public part of that private
 * JWK, and the `kid` must be the RFC 7638 thumbprint of that public JWK. A row that fails is
 * refused and logged by `kid` only. So someone who can write to the database but has no
 * `APP_KEY` can't swap a public key, or insert a key of their own, to forge tokens.
 *
 * **Cache.** The rows are re-read at most every 60 seconds (and at once after a rotation in this
 * process). A key published `prepublishHours` ahead is therefore known to every server long
 * before it signs.
 *
 * @module
 */
import {
  type CryptoKey,
  calculateJwkThumbprint,
  exportJWK,
  generateKeyPair,
  importJWK,
  type JWK,
} from 'jose'
import { OAuthError } from '../errors.ts'
import { isVerifiable, type KeyRow, type KeyStore, signingKeyAt } from './key-store.ts'
import type { KeySealer } from './sealer.ts'

/** The algorithms keys are made for. ES256 signs access tokens (§5.4). */
export const ACCESS_TOKEN_ALG = 'ES256'

/** How long loaded keys are trusted before the rows are read again. */
export const KEY_CACHE_MS = 60_000

/** The public members of a key, for each key type (RFC 7517/7518). */
const PUBLIC_MEMBERS: Readonly<Record<string, readonly string[]>> = {
  EC: ['kty', 'crv', 'x', 'y'],
  RSA: ['kty', 'n', 'e'],
}

/**
 * A key ready to use.
 *
 * @example
 * const key = await ring.signingKey(now)
 */
export interface LoadedKey {
  readonly kid: string
  readonly alg: string
  readonly publicJwk: JWK
  readonly activatedAt: number
  readonly retiredAt: number | undefined
  /** The private key (only for keys that may still sign). */
  readonly privateKey: CryptoKey | undefined
  readonly publicKey: CryptoKey
}

/** A freshly generated key, sealed and ready to insert. */
export interface GeneratedKey {
  readonly kid: string
  readonly publicJwk: string
  readonly privateJwkSealed: string
}

/** A logger for refused rows (`kid` only). */
export interface KeyRingLog {
  error(message: string, fields: Readonly<Record<string, unknown>>): void
}

/**
 * Generate a key pair for `alg`, as a sealed row.
 *
 * @example
 * const fresh = await generateKey('ES256', sealer)
 */
export async function generateKey(alg: string, sealer: KeySealer): Promise<GeneratedKey> {
  const { privateKey } = await generateKeyPair(alg, { extractable: true })
  const privateJwk = await exportJWK(privateKey)
  const publicJwk = publicPart(privateJwk)
  const kid = await calculateJwkThumbprint(publicJwk, 'sha256')
  return {
    kid,
    publicJwk: JSON.stringify(publicJwk),
    privateJwkSealed: sealer.seal(JSON.stringify(privateJwk), { kid, alg }),
  }
}

/**
 * The public part of a JWK: only the members a public key has, in a fixed order.
 *
 * @throws TypeError for a key type this server doesn't make.
 * @example
 * publicPart(privateJwk) // { kty: 'EC', crv: 'P-256', x: '…', y: '…' }
 */
export function publicPart(jwk: JWK): JWK {
  const members = jwk.kty === undefined ? undefined : PUBLIC_MEMBERS[jwk.kty]
  if (members === undefined) throw new TypeError('Unsupported key type.')
  const out: Record<string, unknown> = {}
  for (const member of members) {
    const value = (jwk as Readonly<Record<string, unknown>>)[member]
    if (typeof value !== 'string') throw new TypeError(`The key has no ${member}.`)
    out[member] = value
  }
  return out as JWK
}

/**
 * The loaded keys of one algorithm (see the module docs).
 *
 * @example
 * const ring = new KeyRing({ alg: 'ES256', store, sealer, log, maxLifetimeMs: () => 3_600_000 })
 */
export class KeyRing {
  readonly #alg: string
  readonly #store: KeyStore
  readonly #sealer: KeySealer
  readonly #log: KeyRingLog
  readonly #maxLifetimeMs: number
  #cache: { readonly at: number; readonly keys: readonly LoadedKey[] } | undefined

  constructor(options: {
    readonly alg: string
    readonly store: KeyStore
    readonly sealer: KeySealer
    readonly log: KeyRingLog
    /** The longest lifetime of a token these keys sign, in milliseconds. */
    readonly maxLifetimeMs: number
  }) {
    this.#alg = options.alg
    this.#store = options.store
    this.#sealer = options.sealer
    this.#log = options.log
    this.#maxLifetimeMs = options.maxLifetimeMs
  }

  /** Forget the loaded keys (after a rotation in this process). */
  invalidate(): void {
    this.#cache = undefined
  }

  /**
   * Every published key at `now` (next, current, recently retired), integrity-checked.
   *
   * @example
   * const keys = await ring.verifyKeys(now)
   */
  async verifyKeys(now: number): Promise<readonly LoadedKey[]> {
    if (this.#cache === undefined || now - this.#cache.at >= KEY_CACHE_MS || now < this.#cache.at) {
      const rows = await this.#store.list(this.#alg)
      const loaded: LoadedKey[] = []
      for (const row of rows) {
        if (!isVerifiable(row, now, this.#maxLifetimeMs)) continue
        const key = await this.#load(row, now)
        if (key !== undefined) loaded.push(key)
      }
      this.#cache = { at: now, keys: loaded }
    }
    return this.#cache.keys.filter((key) => isVerifiable(key, now, this.#maxLifetimeMs))
  }

  /**
   * The key that signs at `now`.
   *
   * @throws OAuthError `oauth_signing_key_missing` when there is none (run `oauth:keys:rotate`).
   * @example
   * const key = await ring.signingKey(now)
   */
  async signingKey(now: number): Promise<LoadedKey & { readonly privateKey: CryptoKey }> {
    const key = signingKeyAt(await this.verifyKeys(now), now)
    if (key?.privateKey === undefined) throw new OAuthError('oauth_signing_key_missing')
    return key as LoadedKey & { readonly privateKey: CryptoKey }
  }

  /**
   * The published key with this `kid`, if any.
   *
   * @example
   * const key = await ring.find(header.kid, now)
   */
  async find(kid: string, now: number): Promise<LoadedKey | undefined> {
    return (await this.verifyKeys(now)).find((key) => key.kid === kid)
  }

  /**
   * The JWKS entries (public keys only).
   *
   * @example
   * const { keys } = { keys: await ring.jwks(now) }
   */
  async jwks(now: number): Promise<readonly JWK[]> {
    return (await this.verifyKeys(now)).map((key) => ({
      ...key.publicJwk,
      kid: key.kid,
      alg: key.alg,
      use: 'sig',
    }))
  }

  async #load(row: KeyRow, now: number): Promise<LoadedKey | undefined> {
    try {
      const privateJwk = JSON.parse(
        this.#sealer.open(row.privateJwkSealed, { kid: row.kid, alg: row.alg }),
      ) as JWK
      const stored = JSON.parse(row.publicJwk) as JWK
      const derived = publicPart(privateJwk)
      if (JSON.stringify(publicPart(stored)) !== JSON.stringify(derived))
        throw new Error('public key mismatch')
      if ((await calculateJwkThumbprint(derived, 'sha256')) !== row.kid)
        throw new Error('kid mismatch')
      const mayStillSign = row.retiredAt === undefined || row.retiredAt > now
      return {
        kid: row.kid,
        alg: row.alg,
        publicJwk: derived,
        activatedAt: row.activatedAt,
        retiredAt: row.retiredAt,
        privateKey: mayStillSign
          ? ((await importJWK(privateJwk, row.alg)) as CryptoKey)
          : undefined,
        publicKey: (await importJWK(derived, row.alg)) as CryptoKey,
      }
    } catch {
      // Logged by kid only: never the row, the JWK or the error message.
      this.#log.error('oauth-server: a signing key failed its integrity check and is not used', {
        kid: row.kid.slice(0, 64),
        alg: row.alg.slice(0, 8),
        code: 'oauth_signing_key_invalid',
        hint: 'Run node strut oauth:keys:rotate --emergency to replace every key of this algorithm.',
      })
      return undefined
    }
  }
}
