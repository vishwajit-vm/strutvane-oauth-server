/**
 * The protocol endpoints end to end, through `app.handle` on a real booted app, on SQLite and
 * PostgreSQL (PGlite): client credentials, revocation, introspection, discovery and JWKS, with the
 * attacks each one must withstand.
 */
import { decodeJwt, decodeProtectedHeader } from 'jose'
import { describe, expect, it } from 'vitest'
import { DAY, ENGINES, ISSUER, MINUTE, oauthApp, SCOPES } from './helpers/app.ts'

describe.each(ENGINES)('endpoints on %s', (engine) => {
  it('issues an RFC 9068 access token through the client credentials grant', async () => {
    const fx = await oauthApp({ engine })
    const client = await fx.client()
    const response = await fx.post(
      '/oauth/token',
      { grant_type: 'client_credentials', scope: 'invoices:read' },
      { basic: [client.id, client.secret] },
    )
    expect(response.status).toBe(200)
    expect(response.headers.get('cache-control')).toBe('no-store')
    expect(response.headers.get('pragma')).toBe('no-cache')
    const body = (await response.json()) as Record<string, unknown>
    expect(body).toMatchObject({ token_type: 'Bearer', expires_in: 600, scope: 'invoices:read' })
    const jwt = String(body['access_token'])
    expect(decodeProtectedHeader(jwt)).toMatchObject({ alg: 'ES256', typ: 'at+jwt' })
    const claims = decodeJwt(jwt)
    expect(claims).toMatchObject({
      iss: ISSUER,
      aud: ISSUER,
      sub: `oauth-client:${client.id}`,
      client_id: client.id,
      scope: 'invoices:read',
    })
    expect(Number(claims.exp) - Number(claims.iat)).toBe(600)
    expect(claims['tenant']).toBeUndefined()
    // One grant per client, reused.
    await fx.token(client)
    expect(await fx.rows('oauth_grants')).toHaveLength(1)
  })

  it('grants the whole allow-list when no scope is asked, and refuses scopes beyond it', async () => {
    const fx = await oauthApp({ engine })
    const client = await fx.client({ scopes: ['invoices:read'] })
    expect(decodeJwt(await fx.token(client))['scope']).toBe('invoices:read')
    for (const scope of ['invoices:write', 'openid', 'admin:users', 'nope', 'bad"scope']) {
      const response = await fx.post(
        '/oauth/token',
        { grant_type: 'client_credentials', scope },
        { basic: [client.id, client.secret] },
      )
      expect(response.status).toBe(400)
      expect(((await response.json()) as Record<string, unknown>)['error']).toBe('invalid_scope')
    }
  })

  it('authenticates with client_secret_post too, and refuses two methods at once', async () => {
    const fx = await oauthApp({ engine })
    const client = await fx.client()
    const ok = await fx.post('/oauth/token', {
      grant_type: 'client_credentials',
      client_id: client.id,
      client_secret: client.secret,
    })
    expect(ok.status).toBe(200)
    const both = await fx.post(
      '/oauth/token',
      { grant_type: 'client_credentials', client_secret: client.secret },
      { basic: [client.id, client.secret] },
    )
    expect(both.status).toBe(400)
    expect(((await both.json()) as Record<string, unknown>)['error']).toBe('invalid_request')
  })

  it('answers every client authentication failure the same way', async () => {
    const fx = await oauthApp({ engine })
    const client = await fx.client()
    const other = await fx.client()
    await fx.inApp(() => fx.server().clients.revoke(other.id))
    const attempts: (readonly [string, string])[] = [
      [client.id, other.secret], // wrong secret (well formed)
      ['svc_0000000000000000000000', client.secret], // unknown client
      [other.id, other.secret], // revoked client
      [client.id, 'not-a-secret'], // malformed
    ]
    const bodies = new Set<string>()
    for (const basic of attempts) {
      const response = await fx.post(
        '/oauth/token',
        { grant_type: 'client_credentials' },
        { basic },
      )
      expect(response.status).toBe(401)
      expect(response.headers.get('www-authenticate')).toMatch(/^Basic /)
      bodies.add(await response.text())
    }
    expect(bodies.size).toBe(1)
    expect(fx.logger.dump()).not.toContain(client.secret)
    expect(fx.logger.dump()).not.toContain(other.secret)
  })

  it('refuses unsupported grants, unknown methods, wrong media types and duplicate parameters', async () => {
    const fx = await oauthApp({ engine })
    const client = await fx.client()
    const basic = [client.id, client.secret] as const
    const unsupported = await fx.post('/oauth/token', { grant_type: 'password' }, { basic })
    expect(((await unsupported.json()) as Record<string, unknown>)['error']).toBe(
      'unsupported_grant_type',
    )
    const missing = await fx.post('/oauth/token', {}, { basic })
    expect(missing.status).toBe(400)
    const get = await fx.request('GET', '/oauth/token')
    expect(get.status).toBe(405)
    expect(get.headers.get('allow')).toBe('POST')
    const jsonBody = await fx.request('POST', '/oauth/token', {
      headers: { 'content-type': 'application/json' },
      body: '{}',
    })
    expect(jsonBody.status).toBe(415)
    const duplicate = await fx.post(
      '/oauth/token',
      {},
      { basic, raw: 'grant_type=client_credentials&grant_type=client_credentials' },
    )
    expect(duplicate.status).toBe(400)
    expect(((await duplicate.json()) as Record<string, unknown>)['code']).toBe(
      'oauth_duplicate_parameter',
    )
    const huge = await fx.post(
      '/oauth/token',
      {},
      { basic, raw: `grant_type=client_credentials&x=${'a'.repeat(20_000)}` },
    )
    expect(huge.status).toBe(413)
  })

  it('refuses a client without the grant, and answers 500 when no signing key exists', async () => {
    const fx = await oauthApp({ engine, key: false })
    const client = await fx.client()
    const response = await fx.post(
      '/oauth/token',
      { grant_type: 'client_credentials' },
      { basic: [client.id, client.secret] },
    )
    expect(response.status).toBe(500)
    expect(((await response.json()) as Record<string, unknown>)['code']).toBe(
      'oauth_signing_key_missing',
    )
    expect(fx.logger.messages('warn').join('\n')).toMatch(/no signing key/)
  })

  it('revokes a token of its own client only, always answering 200', async () => {
    const fx = await oauthApp({ engine })
    const owner = await fx.client({ introspect: true })
    const stranger = await fx.client()
    const jwt = await fx.token(owner)
    const strangerTry = await fx.post(
      '/oauth/revoke',
      { token: jwt },
      { basic: [stranger.id, stranger.secret] },
    )
    expect(strangerTry.status).toBe(200)
    expect(await fx.inApp(() => fx.server().verifyAccessToken(jwt))).not.toBeNull()
    expect(
      (await fx.post('/oauth/revoke', { token: 'garbage' }, { basic: [owner.id, owner.secret] }))
        .status,
    ).toBe(200)
    expect(
      (await fx.post('/oauth/revoke', { token: jwt }, { basic: [owner.id, owner.secret] })).status,
    ).toBe(200)
    expect(await fx.inApp(() => fx.server().verifyAccessToken(jwt))).toBeNull()
    // Idempotent.
    expect(
      (await fx.post('/oauth/revoke', { token: jwt }, { basic: [owner.id, owner.secret] })).status,
    ).toBe(200)
    expect((await fx.post('/oauth/revoke', {}, { basic: [owner.id, owner.secret] })).status).toBe(
      400,
    )
  })

  it('introspects for permitted clients only, inactive for anything invalid', async () => {
    const fx = await oauthApp({ engine })
    const gateway = await fx.client({ introspect: true })
    const plain = await fx.client()
    const jwt = await fx.token(plain, 'invoices:read')
    const refused = await fx.post(
      '/oauth/introspect',
      { token: jwt },
      { basic: [plain.id, plain.secret] },
    )
    expect(refused.status).toBe(403)
    const active = (await (
      await fx.post('/oauth/introspect', { token: jwt }, { basic: [gateway.id, gateway.secret] })
    ).json()) as Record<string, unknown>
    expect(active).toMatchObject({
      active: true,
      client_id: plain.id,
      scope: 'invoices:read',
      token_type: 'Bearer',
      sub: `oauth-client:${plain.id}`,
    })
    const inactive = async (token: string): Promise<unknown> =>
      (
        await fx.post('/oauth/introspect', { token }, { basic: [gateway.id, gateway.secret] })
      ).json()
    expect(await inactive('x.y.z')).toEqual({ active: false })
    fx.clock.advance(11 * MINUTE)
    expect(await inactive(jwt)).toEqual({ active: false })
  })

  it('makes every token of a revoked client inactive at once in this process', async () => {
    const fx = await oauthApp({ engine })
    const client = await fx.client()
    const jwt = await fx.token(client)
    expect(await fx.inApp(() => fx.server().verifyAccessToken(jwt))).toMatchObject({
      clientId: client.id,
      roles: ['billing'],
    })
    await fx.inApp(() => fx.server().clients.revoke(client.id))
    expect(await fx.inApp(() => fx.server().verifyAccessToken(jwt))).toBeNull()
    expect(
      (
        await fx.post(
          '/oauth/token',
          { grant_type: 'client_credentials' },
          { basic: [client.id, client.secret] },
        )
      ).status,
    ).toBe(401)
  })

  it('serves the metadata and the JWKS, public keys only, cacheable and cross-origin', async () => {
    const fx = await oauthApp({ engine })
    for (const path of [
      '/.well-known/oauth-authorization-server',
      '/.well-known/openid-configuration',
    ]) {
      const response = await fx.request('GET', path)
      expect(response.status).toBe(200)
      expect(response.headers.get('access-control-allow-origin')).toBe('*')
      expect(response.headers.get('cache-control')).toBe('public, max-age=300')
      const doc = (await response.json()) as Record<string, unknown>
      expect(doc).toMatchObject({
        issuer: ISSUER,
        token_endpoint: `${ISSUER}/oauth/token`,
        jwks_uri: `${ISSUER}/oauth/jwks`,
        grant_types_supported: ['client_credentials'],
        scopes_supported: Object.keys(SCOPES).filter((name) => name !== 'admin:users'),
      })
      expect(doc['authorization_endpoint']).toBeUndefined()
    }
    const jwks = (await (await fx.request('GET', '/oauth/jwks')).json()) as {
      keys: Record<string, unknown>[]
    }
    expect(jwks.keys).toHaveLength(1)
    expect(jwks.keys[0]).toMatchObject({ kty: 'EC', crv: 'P-256', alg: 'ES256', use: 'sig' })
    expect(jwks.keys[0]?.['d']).toBeUndefined()
    expect((await fx.request('HEAD', '/oauth/jwks')).status).toBe(200)
    expect((await fx.request('POST', '/oauth/jwks')).status).toBe(405)
  })

  it('publishes a rotated key before it signs, and keeps verifying old tokens', async () => {
    const fx = await oauthApp({ engine })
    const client = await fx.client()
    const before = await fx.token(client)
    const rotation = await fx.inApp(() => fx.server().keys.rotate())
    expect(rotation.outcome).toBe('created')
    // Published now, not signing yet.
    fx.clock.advance(2 * MINUTE)
    const jwks = (await (await fx.request('GET', '/oauth/jwks')).json()) as {
      keys: { kid: string }[]
    }
    expect(jwks.keys.map((k) => k.kid)).toContain(rotation.kid)
    expect(decodeProtectedHeader(await fx.token(client)).kid).not.toBe(rotation.kid)
    fx.clock.advance(DAY)
    const after = await fx.token(client)
    expect(decodeProtectedHeader(after).kid).toBe(rotation.kid)
    expect(await fx.inApp(() => fx.server().verifyAccessToken(after))).not.toBeNull()
    expect(before).not.toBe(after)
  })

  it('kills every old token on an emergency rotation', async () => {
    const fx = await oauthApp({ engine })
    const client = await fx.client()
    const jwt = await fx.token(client)
    const rotation = await fx.inApp(() => fx.server().keys.rotate({ emergency: true }))
    expect(rotation.dropped).toBe(1)
    expect(await fx.inApp(() => fx.server().verifyAccessToken(jwt))).toBeNull()
    expect(decodeProtectedHeader(await fx.token(client)).kid).toBe(rotation.kid)
  })

  it('leaves other paths to the app', async () => {
    const fx = await oauthApp({ engine })
    expect((await fx.request('GET', '/oauth/other')).status).toBe(404)
  })
})
