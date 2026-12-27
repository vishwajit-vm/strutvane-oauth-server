/**
 * Settings, the issuer and the scope map: unknown keys refused, the issuer only an https origin,
 * and no scope that reaches identity, roles, tenancy or audit unless it is operator-only.
 */
import { describe, expect, it } from 'vitest'
import { isOAuthError } from '../src/errors.ts'
import { formatMessage, OAUTH_MESSAGES_EN } from '../src/messages.ts'
import {
  ceilingOf,
  checkScopeMap,
  clientCredentialsScopes,
  effectiveScopes,
  PROTECTED_RESOURCES,
  scopeRefusal,
} from '../src/scopes.ts'
import { hasControlCharacter, issuerFrom, resolveSettings } from '../src/settings.ts'
import { SCOPES } from './helpers/app.ts'

const reason = (work: () => unknown): string => {
  try {
    work()
  } catch (error) {
    if (isOAuthError(error)) return error.reason
    throw error
  }
  return 'ok'
}

describe('settings', () => {
  it('has safe defaults', () => {
    const settings = resolveSettings(undefined)
    expect(settings).toMatchObject({ enabled: true, audience: undefined, accessTokenTtl: 600 })
    expect(settings.rateLimits).toEqual({
      token: 60,
      tokenFailures: 20,
      revoke: 60,
      introspect: 600,
    })
    expect(resolveSettings({ audience: '' }).audience).toBeUndefined()
  })

  it('refuses unknown keys, out-of-range values and OIDC scope names', () => {
    expect(reason(() => resolveSettings({ ttll: {} }))).toBe('oauth_invalid_config')
    expect(reason(() => resolveSettings({ ttl: { accessToken: 99_999 } }))).toBe(
      'oauth_invalid_config',
    )
    expect(
      reason(() =>
        resolveSettings({ scopes: { openid: { permissions: ['a.b'], description: 'x' } } }),
      ),
    ).toBe('oauth_invalid_config')
    expect(
      reason(() =>
        resolveSettings({ scopes: { 'a b': { permissions: ['a.b'], description: 'x' } } }),
      ),
    ).toBe('oauth_invalid_config')
    expect(
      reason(() => resolveSettings({ scopes: { a: { permissions: [], description: 'x' } } })),
    ).toBe('oauth_invalid_config')
    expect(reason(() => resolveSettings({ audience: 'has space' }))).toBe('oauth_invalid_config')
  })

  it('takes the issuer from APP_URL only, https outside local', () => {
    expect(issuerFrom('https://id.example.com/', 'production')).toBe('https://id.example.com')
    expect(issuerFrom('http://localhost:3000', 'local')).toBe('http://localhost:3000')
    for (const [url, env] of [
      ['http://id.example.com', 'production'],
      ['', 'production'],
      ['not a url', 'local'],
      ['https://u:p@id.example.com', 'production'],
      ['https://id.example.com/app', 'production'],
      ['https://id.example.com/?q=1', 'production'],
    ] as const)
      expect(reason(() => issuerFrom(url, env))).toBe('oauth_invalid_config')
  })

  it('formats catalog messages and falls back to English', () => {
    expect(
      formatMessage('oauth.reason.oauth_missing_parameter', { name: 'token' }, OAUTH_MESSAGES_EN),
    ).toContain('token')
    expect(
      formatMessage(
        'oauth.reason.oauth_missing_parameter',
        { name: 'token' },
        { 'oauth.reason.oauth_missing_parameter': 'Falta {name}' },
      ),
    ).toBe('Falta token')
  })
})

describe('scope map', () => {
  const settings = resolveSettings({ scopes: SCOPES })

  it('accepts a safe map and refuses *, malformed and protected permissions', () => {
    expect(() => checkScopeMap(settings.scopes, PROTECTED_RESOURCES)).not.toThrow()
    const bad = (permissions: string[], operatorOnly = false) =>
      reason(() =>
        checkScopeMap(
          resolveSettings({ scopes: { s: { permissions, description: 'x', operatorOnly } } })
            .scopes,
          PROTECTED_RESOURCES,
        ),
      )
    expect(bad(['*'])).toBe('oauth_invalid_scope_map')
    expect(bad(['invoice'])).toBe('oauth_invalid_scope_map')
    for (const resource of ['user', 'role', 'tenant', 'auditEvent', 'oauthClient'])
      expect(bad([`${resource}.view`])).toBe('oauth_invalid_scope_map')
    expect(bad(['user.view'], true)).toBe('ok')
  })

  it('narrows client credentials to the allow-list and the map', () => {
    const tenantHolder = { platform: false, tenancy: true }
    expect(
      clientCredentialsScopes([], ['invoices:read', 'gone'], settings.scopes, tenantHolder),
    ).toEqual(['invoices:read'])
    expect(
      reason(() =>
        clientCredentialsScopes(['gone'], ['invoices:read', 'gone'], settings.scopes, tenantHolder),
      ),
    ).toBe('oauth_invalid_scope')
    expect(
      reason(() => clientCredentialsScopes(['openid'], ['openid'], settings.scopes, tenantHolder)),
    ).toBe('oauth_invalid_scope')
    expect(
      ceilingOf(['invoices:read', 'invoices:read', 'missing', 'openid'], settings.scopes),
    ).toEqual(['invoice.viewAny', 'invoice.view'])
    expect(ceilingOf(['__proto__'], settings.scopes)).toEqual([])
  })

  it('applies the holder rules again at issuance and verification, so map changes apply at once', () => {
    const map = resolveSettings({
      scopes: {
        'reports:read': { permissions: ['report.view'], description: 'r', platform: true },
        'invoices:read': { permissions: ['invoice.view'], description: 'i' },
        'admin:users': { permissions: ['user.viewAny'], description: 'a', operatorOnly: true },
      },
    }).scopes
    const tenantClient = { platform: false, tenancy: true }
    const platformClient = { platform: true, tenancy: true }
    expect(scopeRefusal('admin:users', map, tenantClient)).toMatch(/operatorOnly/)
    expect(scopeRefusal('admin:users', map, platformClient)).toBeUndefined()
    expect(scopeRefusal('invoices:read', map, platformClient)).toMatch(/platform/)
    expect(scopeRefusal('invoices:read', map, { platform: true, tenancy: false })).toBeUndefined()
    expect(scopeRefusal('openid', map, platformClient)).toMatch(/user/)
    expect(scopeRefusal('missing', map, platformClient)).toMatch(/not in/)
    // A tenant client that was given a scope before it became operatorOnly can't get it now.
    expect(
      clientCredentialsScopes([], ['invoices:read', 'admin:users'], map, tenantClient),
    ).toEqual(['invoices:read'])
    expect(
      reason(() => clientCredentialsScopes(['admin:users'], ['admin:users'], map, tenantClient)),
    ).toBe('oauth_invalid_scope')
    // Existing tokens narrow too: the carried scopes meet the grant, the client and the map.
    expect(
      effectiveScopes(
        ['invoices:read', 'admin:users', 'reports:read'],
        [
          ['invoices:read', 'admin:users', 'reports:read'],
          ['invoices:read', 'admin:users'],
        ],
        map,
        tenantClient,
      ),
    ).toEqual(['invoices:read'])
  })
})

describe('hasControlCharacter', () => {
  it('refuses C0 and C1 controls, bidirectional overrides and zero-width characters', () => {
    for (const bad of [
      'a\u0000',
      'a\u001b[31m',
      'a\u007f',
      'a\u009b',
      'a\u202eb',
      'a\u200bb',
      'a\u2028b',
      '\ufeff',
    ])
      expect(hasControlCharacter(bad)).toBe(true)
    for (const good of ['Billing sync', 'Zahlungen – Ü', '請求', 'a b'])
      expect(hasControlCharacter(good)).toBe(false)
  })
})
