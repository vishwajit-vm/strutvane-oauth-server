/**
 * Signing-key rotation (RFC-0031 §7).
 *
 * - **Planned rotation** (`oauth:keys:rotate`, and the daily schedule once a key is older than
 *   `keys.rotationDays`): the new key is published at once and signs from `prepublishHours` later,
 *   when the old key retires. Verifiers that cache the JWKS (5 minutes) already hold the new key
 *   when the first token signed with it arrives. The old key stays published until every token it
 *   signed has expired.
 * - **The first key** signs at once: nothing could have cached a JWKS yet.
 * - **Emergency rotation** (`--emergency`, a suspected leak): the new key signs at once and every
 *   other key of the algorithm is deleted, so tokens they signed stop verifying immediately.
 *   Clients simply ask for new tokens.
 * - A planned rotation while a `next` key is still waiting does nothing (idempotent), so the
 *   schedule running on several servers adds one key, not several.
 *
 * @module
 */
import type { OAuthAudit } from '../events.ts'
import { ACCESS_TOKEN_ALG, generateKey, type KeyRing } from './key-ring.ts'
import { type KeyRow, type KeyStore, signingKeyAt, stateAt } from './key-store.ts'
import type { KeySealer } from './sealer.ts'

/**
 * What a rotation did.
 *
 * @example
 * const result = await keys.rotate({ emergency: false })
 */
export interface RotationResult {
  readonly kid: string | undefined
  readonly activatesAt: number | undefined
  /** `skipped`: a newer key was already waiting (or the current one is not due, for `ifDue`). */
  readonly outcome: 'created' | 'skipped'
  readonly dropped: number
}

/**
 * A key as listed for an operator (public facts only).
 *
 * @example
 * const keys = await admin.list()
 */
export interface KeyListing {
  readonly kid: string
  readonly alg: string
  readonly state: 'next' | 'current' | 'retired'
  readonly createdAt: number
  readonly activatedAt: number
  readonly retiredAt: number | undefined
}

/** What key management needs. */
export interface KeyAdminDeps {
  readonly store: KeyStore
  readonly ring: KeyRing
  readonly sealer: KeySealer
  readonly audit: OAuthAudit
  readonly now: () => number
  readonly rotationDays: number
  readonly prepublishHours: number
  readonly maxLifetimeMs: number
}

/**
 * Key management.
 *
 * @example
 * const admin = new KeyAdmin(deps)
 * await admin.rotate({ emergency: false })
 */
export class KeyAdmin {
  readonly #deps: KeyAdminDeps

  constructor(deps: KeyAdminDeps) {
    this.#deps = deps
  }

  /**
   * Rotate the access-token signing key (see the module docs). With `ifDue`, only when there is no
   * signing key or the current one is older than `rotationDays` (the schedule's mode).
   *
   * @example
   * await admin.rotate({ emergency: true })
   */
  async rotate(
    options: { readonly emergency?: boolean; readonly ifDue?: boolean } = {},
  ): Promise<RotationResult> {
    const { store, ring, sealer, audit, now: clock } = this.#deps
    const now = clock()
    const alg = ACCESS_TOKEN_ALG
    const rows = await store.list(alg)
    const current = signingKeyAt(rows, now)
    const waiting = rows.some((row) => row.activatedAt > now)
    if (options.emergency !== true) {
      if (waiting) return skipped()
      if (
        options.ifDue === true &&
        current !== undefined &&
        now - current.activatedAt < this.#deps.rotationDays * 86_400_000
      )
        return skipped()
    }
    const fresh = await generateKey(alg, sealer)
    const immediate = options.emergency === true || current === undefined
    const activatedAt = immediate ? now : now + this.#deps.prepublishHours * 3_600_000
    const row: KeyRow = {
      kid: fresh.kid,
      alg,
      publicJwk: fresh.publicJwk,
      privateJwkSealed: fresh.privateJwkSealed,
      state: immediate ? 'current' : 'next',
      createdAt: now,
      activatedAt,
      retiredAt: undefined,
    }
    await store.insert(row, { retireOthersAt: activatedAt })
    const dropped = options.emergency === true ? await store.dropAllExcept(alg, fresh.kid) : 0
    await store.refreshStates(alg, now)
    ring.invalidate()
    if (options.emergency === true)
      await audit.emit('oauth.key.emergency_rotated', { kid: fresh.kid, alg, dropped })
    else await audit.emit('oauth.key.rotated', { kid: fresh.kid, alg, activatesAt: activatedAt })
    return { kid: fresh.kid, activatesAt: activatedAt, outcome: 'created', dropped }
  }

  /**
   * The keys, with their state now (public facts only: never key material).
   *
   * @example
   * const keys = await admin.list()
   */
  async list(): Promise<readonly KeyListing[]> {
    const now = this.#deps.now()
    const rows = await this.#deps.store.list(ACCESS_TOKEN_ALG)
    return rows.map((row) => ({
      kid: row.kid,
      alg: row.alg,
      state: stateAt(row, rows, now),
      createdAt: row.createdAt,
      activatedAt: row.activatedAt,
      retiredAt: row.retiredAt,
    }))
  }

  /**
   * Delete keys no token can still need, and refresh the stored states.
   *
   * @example
   * const purged = await admin.purge()
   */
  async purge(): Promise<number> {
    const now = this.#deps.now()
    const purged = await this.#deps.store.purge(ACCESS_TOKEN_ALG, now, this.#deps.maxLifetimeMs)
    await this.#deps.store.refreshStates(ACCESS_TOKEN_ALG, now)
    if (purged > 0) this.#deps.ring.invalidate()
    return purged
  }
}

function skipped(): RotationResult {
  return { kid: undefined, activatesAt: undefined, outcome: 'skipped', dropped: 0 }
}
