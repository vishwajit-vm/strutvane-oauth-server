/**
 * The provider in a real booted app: fail-closed boot checks, switched off, without a config file,
 * the bearer hook staying off, audit events without secrets, and rate limits.
 */
import { EventBusToken } from '@strutvane/framework/core'
import { describe, expect, it } from 'vitest'
import { OAuthServerServiceProvider } from '../src/provider.ts'
import { OAuthServerToken } from '../src/tokens.ts'
import { oauthApp, SCOPES } from './helpers/app.ts'

describe('OAuthServerServiceProvider', () => {
  it('fails the boot on an http issuer outside local, a bad config or an unsafe scope map', async () => {
    await expect(
      oauthApp({ appUrl: 'http://id.example.com', environment: 'production', key: false }),
    ).rejects.toThrow(/https/)
    await expect(oauthApp({ settings: { scopez: {} }, key: false })).rejects.toThrow(/scopez/)
    await expect(
      oauthApp({
        settings: { scopes: { all: { permissions: ['user.delete'], description: 'x' } } },
        key: false,
      }),
    ).rejects.toThrow(/protected resource/)
  })

  it('serves nothing when disabled, but keeps the commands and the service', async () => {
    const fx = await oauthApp({
      settings: { enabled: false },
      appUrl: 'http://id.example.com',
      environment: 'production',
      key: false,
    })
    expect((await fx.request('GET', '/oauth/jwks')).status).toBe(404)
    expect(fx.app.container.has(OAuthServerToken)).toBe(true)
    expect(fx.app.commands.some((c) => c.name === 'oauth:client:create')).toBe(true)
    expect(fx.app.schedules).toHaveLength(0)
  })

  it('works without a config file, and says the bearer hook is off', async () => {
    const fx = await oauthApp({ settings: null })
    expect((await fx.request('GET', '/oauth/jwks')).status).toBe(200)
    expect(fx.logger.messages('info').join('\n')).toMatch(/not accepted on app routes yet/)
    expect(new OAuthServerServiceProvider().settings).toBeUndefined()
  })

  it('emits audit events with identifiers only', async () => {
    const fx = await oauthApp()
    const events: { type: string; payload: unknown }[] = []
    fx.app.make(EventBusToken).on(
      'oauth.client.created' as never,
      ((event: { type: string; payload: unknown }) => {
        events.push(event)
      }) as never,
    )
    const client = await fx.client()
    await fx.post('/oauth/token', {
      grant_type: 'client_credentials',
      client_id: client.id,
      client_secret: 'svcs_wrong',
    })
    expect(events.map((e) => e.type)).toEqual(['oauth.client.created'])
    expect(fx.logger.messages('warn').join('\n')).toMatch(/oauth.client_auth.failed/)
    expect(fx.logger.dump()).not.toContain(client.secret)
  })

  it('limits failed authentications per address and requests per client', async () => {
    const fx = await oauthApp({
      settings: { scopes: SCOPES, rateLimits: { token: 3, tokenFailures: 2 } },
    })
    const client = await fx.client()
    const basic = [client.id, client.secret] as const
    for (let i = 0; i < 3; i++)
      expect(
        (await fx.post('/oauth/token', { grant_type: 'client_credentials' }, { basic })).status,
      ).toBe(200)
    const limited = await fx.post('/oauth/token', { grant_type: 'client_credentials' }, { basic })
    expect(limited.status).toBe(429)
    expect(Number(limited.headers.get('retry-after'))).toBeGreaterThan(0)
    const other = await fx.client()
    for (let i = 0; i < 2; i++)
      expect(
        (
          await fx.post(
            '/oauth/token',
            { grant_type: 'client_credentials' },
            { basic: [other.id, client.secret] },
          )
        ).status,
      ).toBe(401)
    // Even the right secret is refused for that client from that address now.
    expect(
      (
        await fx.post(
          '/oauth/token',
          { grant_type: 'client_credentials' },
          { basic: [other.id, other.secret] },
        )
      ).status,
    ).toBe(429)
    // A third client behind the same address (a proxy, NAT) is not locked out by those failures.
    const third = await fx.client()
    expect(
      (
        await fx.post(
          '/oauth/token',
          { grant_type: 'client_credentials' },
          { basic: [third.id, third.secret] },
        )
      ).status,
    ).toBe(200)
  })

  it('caps failures that name no client per address, without auditing past the cap', async () => {
    const fx = await oauthApp({
      settings: { scopes: SCOPES, rateLimits: { tokenFailures: 1 } },
    })
    // The address-wide budget is ten times the per-client one.
    for (let i = 0; i < 10; i++)
      expect(
        (await fx.post('/oauth/token', { grant_type: 'client_credentials', client_id: 'nope' }))
          .status,
      ).toBe(401)
    const audited = () =>
      fx.logger.messages('warn').filter((m) => m.includes('oauth.client_auth.failed')).length
    expect(audited()).toBe(10)
    for (let i = 0; i < 5; i++)
      expect(
        (await fx.post('/oauth/token', { grant_type: 'client_credentials', client_id: 'nope' }))
          .status,
      ).toBe(429)
    expect(audited()).toBe(10)
  })

  it('counts a parallel burst of wrong secrets before checking any of them', async () => {
    const fx = await oauthApp({
      settings: { scopes: SCOPES, rateLimits: { tokenFailures: 3 } },
    })
    const client = await fx.client()
    const statuses = await Promise.all(
      Array.from({ length: 10 }, () =>
        fx.post(
          '/oauth/token',
          { grant_type: 'client_credentials' },
          { basic: [client.id, 'svcs_wrong'] },
        ),
      ),
    ).then((responses) => responses.map((r) => r.status))
    expect(statuses.filter((s) => s === 401).length).toBeLessThanOrEqual(3)
    expect(statuses.filter((s) => s === 429).length).toBeGreaterThanOrEqual(7)
  })
})
