/**
 * Keyed digests of secrets (RFC-0031 §6): HMAC-SHA256 under a subkey of `APP_KEY`
 * (`KeyringToken.derive('oauth-server.digest')`, the framework's HKDF derivation).
 *
 * **Why keyed and not a plain hash:** someone who can write to the database can't plant a secret
 * of their choice (they would need `APP_KEY` to compute its digest), and a database dump alone
 * can't be used to test guesses.
 *
 * **Key rotation:** each digest records the id of the `APP_KEY` that made it. Verification uses
 * that key while the keyring still has it (`APP_PREVIOUS_KEYS`), and the caller re-digests under
 * the current key after a successful use. Dropping an old key from `APP_PREVIOUS_KEYS` makes the
 * secrets it digested unusable (documented).
 *
 * Comparison is constant-time (`timingSafeEqual` over the 32-byte MACs).
 *
 * @module
 */
import { createHmac, timingSafeEqual } from 'node:crypto'
import type { Keyring } from '@strutvane/framework'

/** The keyring purpose of the digest subkey. */
export const DIGEST_PURPOSE = 'oauth-server.digest'

/**
 * A digest and the id of the app key that made it.
 *
 * @example
 * const stored: Digest = { digest: '9c1f…', keyId: '3f2a9b0c4d5e6f70' }
 */
export interface Digest {
  /** HMAC-SHA256, hex. */
  readonly digest: string
  /** The `APP_KEY` id (16 hex characters). */
  readonly keyId: string
}

/**
 * Digests over one keyring.
 *
 * @example
 * const digests = new Digests(app.make(KeyringToken))
 */
export class Digests {
  readonly #keyring: Keyring

  constructor(keyring: Keyring) {
    this.#keyring = keyring
  }

  /**
   * The digest of `value` under the current app key.
   *
   * @example
   * const { digest, keyId } = digests.make(secret)
   */
  make(value: string): Digest {
    const key = this.#keyring.current
    return { digest: mac(this.#keyring.derive(DIGEST_PURPOSE, key), value), keyId: key.id }
  }

  /**
   * Does `value` match `stored`? `false` when the key that made it is gone. A missing `stored`
   * (an unknown client) still runs one MAC and one comparison, so "unknown" and "wrong" take
   * the same time.
   *
   * @example
   * if (!digests.matches(given, row)) throw new OAuthError('oauth_client_auth_failed')
   */
  matches(value: string, stored: Digest | undefined): boolean {
    const key = stored === undefined ? undefined : this.#keyring.byId(stored.keyId)
    const subkey = this.#keyring.derive(DIGEST_PURPOSE, key ?? this.#keyring.current)
    const given = Buffer.from(mac(subkey, value), 'hex')
    const expected =
      stored !== undefined && /^[0-9a-f]{64}$/.test(stored.digest)
        ? Buffer.from(stored.digest, 'hex')
        : Buffer.alloc(32)
    const same = timingSafeEqual(given, expected)
    return same && key !== undefined && stored !== undefined
  }

  /**
   * Was `stored` made with an older app key (so it should be re-digested after a successful use)?
   *
   * @example
   * if (digests.isStale(row)) await store.redigest(row.id, digests.make(secret))
   */
  isStale(stored: Digest): boolean {
    return stored.keyId !== this.#keyring.current.id
  }
}

function mac(key: Buffer, value: string): string {
  return createHmac('sha256', key).update(value, 'utf8').digest('hex')
}
