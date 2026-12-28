/**
 * Audit events (RFC-0031 §10.2). Every event goes out two ways: on the framework's event bus
 * (`EventBusToken`, at-least-once, where an audit package records it) and as a structured log line,
 * so nothing is silently dropped.
 *
 * **No event or log line carries a token, a secret, a key or a code.** Payloads hold identifiers
 * (client ids, grant ids, key ids) and stable reason codes only. Delivery is best effort: a bus
 * failure is logged by error name and code and never fails the request that caused it.
 *
 * @module
 */
import type { Logger } from '@strutvane/framework/contracts'
import { errorFields } from './errors.ts'

/** The events this package emits. */
export const OAUTH_EVENTS = [
  'oauth.client.created',
  'oauth.client.secret_rotated',
  'oauth.client.revoked',
  'oauth.grant.revoked',
  'oauth.client_auth.failed',
  'oauth.token.rejected',
  'oauth.key.rotated',
  'oauth.key.emergency_rotated',
] as const

/**
 * An event name.
 *
 * @example
 * const type: OAuthEvent = 'oauth.client.revoked'
 */
export type OAuthEvent = (typeof OAUTH_EVENTS)[number]

/** An event payload: identifiers, counts and reason codes only. */
export type OAuthEventPayload = Readonly<Record<string, string | number | boolean | null>>

/** The event-bus members this module uses. */
export interface OAuthBus {
  emit(type: string, payload: unknown, options?: { readonly tenantId?: string }): Promise<unknown>
}

/**
 * Emits audit events.
 *
 * @example
 * await audit.emit('oauth.client.revoked', { clientId, grants: 3 })
 */
export interface OAuthAudit {
  emit(type: OAuthEvent, payload: OAuthEventPayload, tenantId?: string): Promise<void>
}

/** Events logged at `warn` (something to look at); the rest at `info`. */
const WARN: readonly OAuthEvent[] = ['oauth.client_auth.failed', 'oauth.key.emergency_rotated']

/**
 * An audit emitter over `bus` (when the app has one) and `logger`.
 *
 * @example
 * const audit = createAudit(() => app.make(EventBusToken), logger)
 */
export function createAudit(bus: () => OAuthBus | undefined, logger: Logger): OAuthAudit {
  return {
    async emit(type, payload, tenantId) {
      const line = { event: type, ...payload }
      if (WARN.includes(type)) logger.warn(`oauth-server: ${type}`, line)
      else logger.info(`oauth-server: ${type}`, line)
      try {
        await bus()?.emit(type, payload, tenantId === undefined ? {} : { tenantId })
      } catch (error) {
        logger.warn('oauth-server: an audit event could not be published', {
          event: type,
          ...errorFields(error),
        })
      }
    },
  }
}
