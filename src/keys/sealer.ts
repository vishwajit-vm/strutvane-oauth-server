/**
 * Sealing private signing keys at rest (RFC-0031 §7).
 *
 * **The seam.** RFC-0031 asks for AES-256-GCM under `KeyringToken.derive('oauth-server.signing-key')`
 * with additional authenticated data `kid ‖ alg ‖ thumbprint`, through the framework's AEAD helper
 * (`seal` / `openSealed`). Framework 0.5.8 does not export that helper (a gap, listed in NEXT.md),
 * so this module seals with the framework's public `Encrypter` (authenticated encryption under the
 * app keyring, rotation-aware) and binds the ciphertext to the key's identity through its
 * `purpose`, which must match exactly to open it. The guarantee the RFC wants holds: a sealed blob
 * copied to another row (another `kid` or `alg`) does not open. When the framework exports the
 * AEAD helper, only this file changes.
 *
 * Nothing here ever logs or returns key material in an error.
 *
 * @module
 */
import type { Encrypter } from '@strutvane/framework'

/** The purpose prefix (the full purpose adds the key's identity). */
export const SEAL_PURPOSE = 'oauth-server.signing-key'

/**
 * Seals and opens private JWKs, bound to the key's identity.
 *
 * @example
 * const sealed = sealer.seal(JSON.stringify(privateJwk), { kid, alg })
 */
export interface KeySealer {
  seal(plaintext: string, identity: KeyIdentity): string
  /** @throws Error (never with key material) when the blob was altered or belongs to another key. */
  open(sealed: string, identity: KeyIdentity): string
}

/**
 * What a sealed key is bound to. The `kid` is the RFC 7638 thumbprint of the public key, so it
 * binds the thumbprint too.
 *
 * @example
 * const identity: KeyIdentity = { kid: 'NzbLsXh8uDCcd-6MNwXF4W_7noWXFZAfHkxZsRGC9Xs', alg: 'ES256' }
 */
export interface KeyIdentity {
  readonly kid: string
  readonly alg: string
}

/**
 * A sealer over the framework's `Encrypter` (see the module docs).
 *
 * @example
 * const sealer = encrypterSealer(() => app.make(EncrypterToken))
 */
export function encrypterSealer(encrypter: () => Encrypter): KeySealer {
  const purpose = (identity: KeyIdentity): string =>
    `${SEAL_PURPOSE}:${identity.alg}:${identity.kid}`
  return {
    seal: (plaintext, identity) =>
      encrypter().encryptString(plaintext, { purpose: purpose(identity) }),
    open(sealed, identity) {
      try {
        return encrypter().decryptString(sealed, { purpose: purpose(identity) })
      } catch {
        throw Object.assign(
          new Error(`The sealed private key of ${identity.kid.slice(0, 64)} does not open.`),
          {
            name: 'OAuthKeySealBroken',
            code: 'oauth_signing_key_invalid',
          },
        )
      }
    },
  }
}
