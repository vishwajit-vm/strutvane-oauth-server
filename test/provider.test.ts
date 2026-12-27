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
    // Even the right secret is refused from that address now.
    expect(
      (
        await fx.post(
          '/oauth/token',
          { grant_type: 'client_credentials' },
          { basic: [other.id, other.secret] },
        )
      ).status,
    ).toBe(429)
  })
})
