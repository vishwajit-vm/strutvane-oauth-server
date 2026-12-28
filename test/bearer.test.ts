/**
 * The `oauth.bearer` hook with the ceiling seam forced on (it is off in the provider until the
 * framework enforces `Actor.ceiling`): a client-credentials token becomes a `service` actor with
 * the client's roles and a ceiling from its scopes, never `permissions`; a bad token is 401 with no
 * reason; anything else is left alone.
 */
import type { HttpRequestHookPayload } from '@strutvane/framework/http'
import { describe, expect, it } from 'vitest'
import { createBearer } from '../src/bearer.ts'
import { OAUTH_MESSAGES_EN } from '../src/messages.ts'
import { frameworkEnforcesCeiling } from '../src/seams.ts'
import { resolveSettings } from '../src/settings.ts'
import { oauthApp, SCOPES, TENANT_A } from './helpers/app.ts'

const payload = (
  authorization?: string,
  actor: HttpRequestHookPayload['actor'] = null,
): HttpRequestHookPayload => ({
  request: new Request(
    'http://localhost/api/invoices',
    authorization === undefined ? {} : { headers: { authorization } },
  ),
  actor,
  tenant: undefined,
})

async function setup() {
  const fx = await oauthApp()
  const bearer = createBearer({
    settings: resolveSettings({ scopes: SCOPES }),
    tokens: () => fx.server().tokens,
    catalog: OAUTH_MESSAGES_EN,
    tenantContext: (id) => ({ id, strategy: 'shared' }),
  })
  const run = (p: HttpRequestHookPayload) => {
    let stopped = false
    return fx.inApp(async () => ({
      result: await bearer(p, { stop: () => (stopped = true) }),
      stopped: () => stopped,
    }))
  }
  return { fx, run }
}

describe('oauth.bearer (seam forced on)', () => {
  it('is off in this framework release', () => {
    expect(frameworkEnforcesCeiling()).toBe(false)
  })

  it('turns a client-credentials token into a capped service actor', async () => {
    const { fx, run } = await setup()
    const client = await fx.client()
    const { result } = await run(payload(`Bearer ${await fx.token(client, 'invoices:read')}`))
    expect(result?.actor).toMatchObject({
      id: `oauth-client:${client.id}`,
      type: 'service',
      roles: ['billing'],
      ceiling: ['invoice.viewAny', 'invoice.view'],
    })
    expect(result?.actor).not.toHaveProperty('permissions')
    expect(result?.tenant).toBeUndefined()
  })

  it("gives a tenant client's actor its owner tenant", async () => {
    const { fx, run } = await setup()
    const client = await fx.client({ ownerTenantId: TENANT_A, roles: [] })
    const { result } = await run(payload(`Bearer ${await fx.token(client)}`))
    expect(result?.actor).toMatchObject({ tenantId: TENANT_A })
    expect(result?.tenant).toEqual({ id: TENANT_A, strategy: 'shared' })
  })

  it('answers 401 with no reason for a bad access token, and stops the chain', async () => {
    const { fx, run } = await setup()
    const client = await fx.client()
    const jwt = await fx.token(client)
    await fx.inApp(() => fx.server().clients.revoke(client.id))
    const { result, stopped } = await run(payload(`Bearer ${jwt}`))
    expect(result?.response?.status).toBe(401)
    expect(result?.response?.headers.get('www-authenticate')).toBe(
      'Bearer realm="oauth", error="invalid_token"',
    )
    expect(stopped()).toBe(true)
  })

  it('leaves other credentials and identified requests alone', async () => {
    const { fx, run } = await setup()
    const client = await fx.client()
    const jwt = await fx.token(client)
    expect((await run(payload())).result).toBeUndefined()
    expect((await run(payload('Bearer svp_personal_access_token'))).result).toBeUndefined()
    const idToken = `${Buffer.from(JSON.stringify({ alg: 'ES256', typ: 'JWT' })).toString('base64url')}.e30.sig`
    expect((await run(payload(`Bearer ${idToken}`))).result).toBeUndefined()
    const someone = { id: '1', type: 'user' as const, roles: [], attrs: {} }
    expect((await run(payload(`Bearer ${jwt}`, someone))).result).toBeUndefined()
  })
})
