/**
 * Access-token verification against forged and confused tokens (RFC-0031 T-07, T-08, T-19): the
 * algorithm comes from the key, unknown keys and remote key headers are refused, an ID token can't
 * pass as an access token, and tampered key rows are never used.
 */

import { sql, unsafeRaw } from '@strutvane/framework/database'
import { generateKeyPair, SignJWT } from 'jose'
import { describe, expect, it } from 'vitest'
import { isAccessTokenTyp, signAccessToken, verifyAccessToken } from '../src/access-token.ts'
import type { KeyRing } from '../src/keys/key-ring.ts'
import { oauthApp } from './helpers/app.ts'

async function setup() {
  const fx = await oauthApp()
  const client = await fx.client()
  const jwt = await fx.token(client)
  const [header, payload] = jwt.split('.') as [string, string, string]
  const claims = JSON.parse(Buffer.from(payload, 'base64url').toString('utf8')) as Record<
    string,
    unknown
  >
  const head = JSON.parse(Buffer.from(header, 'base64url').toString('utf8')) as Record<
    string,
    unknown
  >
  const verify = (token: string) => fx.inApp(() => fx.server().verifyAccessToken(token))
  return { fx, client, jwt, claims, head, verify }
}

const b64 = (value: unknown): string => Buffer.from(JSON.stringify(value)).toString('base64url')

describe('access token verification', () => {
  it('accepts a genuine token', async () => {
    const { verify, jwt } = await setup()
    expect(await verify(jwt)).not.toBeNull()
  })

  it('refuses alg none, HS256 confusion and a foreign key with the same kid', async () => {
    const { verify, claims, head } = await setup()
    expect(await verify(`${b64({ ...head, alg: 'none' })}.${b64(claims)}.`)).toBeNull()
    expect(await verify(`${b64({ ...head, alg: 'none' })}.${b64(claims)}.AAAA`)).toBeNull()
    const hs = await new SignJWT(claims)
      .setProtectedHeader({ ...head, alg: 'HS256' } as never)
      .sign(new TextEncoder().encode('k'.repeat(32)))
    expect(await verify(hs)).toBeNull()
    const { privateKey } = await generateKeyPair('ES256')
    const forged = await new SignJWT(claims).setProtectedHeader(head as never).sign(privateKey)
    expect(await verify(forged)).toBeNull()
  })

  it('refuses unknown kids, remote key headers and the wrong typ', async () => {
    const { verify, claims, head, fx } = await setup()
    const { privateKey, publicKey } = await generateKeyPair('ES256', { extractable: true })
    for (const extra of [
      { kid: 'unknown' },
      { jku: 'https://evil.example/jwks' },
      { jwk: publicKey },
      { typ: 'JWT' },
      { typ: undefined },
    ]) {
      const token = await new SignJWT(claims)
        .setProtectedHeader({ ...head, ...extra } as never)
        .sign(privateKey)
      expect(await verify(token)).toBeNull()
    }
    // Never signed by us, so not audited (leaked-key.test.ts covers what is).
    expect(fx.logger.messages('info').some((m) => m.includes('oauth.token.rejected'))).toBe(false)
  })

  it('refuses a tampered payload, the wrong audience or issuer, and expired tokens', async () => {
    const { verify, jwt, fx } = await setup()
    const [h, , s] = jwt.split('.') as [string, string, string]
    const claims = JSON.parse(
      Buffer.from(jwt.split('.')[1] ?? '', 'base64url').toString('utf8'),
    ) as Record<string, unknown>
    expect(await verify(`${h}.${b64({ ...claims, scope: 'admin:users' })}.${s}`)).toBeNull()
    expect(await verify(`${jwt}x`)).toBeNull()
    expect(await verify('a'.repeat(5000))).toBeNull()
    fx.clock.advance(600_000 + 31_000)
    expect(await verify(jwt)).toBeNull()
  })

  it('checks iss and aud exactly, and requires every claim', async () => {
    const { privateKey, publicKey } = await generateKeyPair('ES256')
    const key = {
      kid: 'k1',
      alg: 'ES256',
      privateKey,
      publicKey,
      activatedAt: 0,
      retiredAt: undefined,
      publicJwk: {},
    }
    const ring = {
      signingKey: async () => key,
      find: async (kid: string) => (kid === 'k1' ? key : undefined),
    } as unknown as KeyRing
    const now = Date.UTC(2026, 11, 28)
    const { token } = await signAccessToken(
      {
        sub: 'oauth-client:svc_x',
        clientId: 'svc_x',
        scopes: ['a'],
        gid: 'g'.repeat(22),
        tenant: undefined,
      },
      { ring, issuer: 'https://id.example', audience: 'https://api.example', ttlSeconds: 600, now },
    )
    const base = { ring, issuer: 'https://id.example', audience: 'https://api.example', now }
    expect(await verifyAccessToken(token, base)).toMatchObject({ clientId: 'svc_x', scopes: ['a'] })
    const reasons: string[] = []
    const onReject = (reason: string): void => {
      reasons.push(reason)
    }
    expect(
      await verifyAccessToken(token, { ...base, issuer: 'https://id.example/', onReject }),
    ).toBeNull()
    expect(
      await verifyAccessToken(token, { ...base, audience: 'https://other.example', onReject }),
    ).toBeNull()
    expect(await verifyAccessToken(token, { ...base, now: now - 60_000, onReject })).toBeNull()
    // Within the 30 s leeway.
    expect(await verifyAccessToken(token, { ...base, now: now + 600_000 + 20_000 })).not.toBeNull()
    // A validly signed token missing gid is refused.
    const bare = await new SignJWT({ client_id: 'svc_x', scope: 'a' })
      .setProtectedHeader({ alg: 'ES256', kid: 'k1', typ: 'at+jwt' })
      .setIssuer('https://id.example')
      .setAudience('https://api.example')
      .setSubject('s')
      .setIssuedAt(now / 1000)
      .setNotBefore(now / 1000)
      .setExpirationTime(now / 1000 + 60)
      .setJti('j'.repeat(22))
      .sign(privateKey)
    expect(await verifyAccessToken(bare, { ...base, onReject })).toBeNull()
    expect(reasons).toEqual(['invalid', 'invalid', 'invalid', 'missing_claims'])
    expect(isAccessTokenTyp('application/AT+JWT')).toBe(true)
    expect(isAccessTokenTyp('JWT')).toBe(false)
    expect(isAccessTokenTyp(1)).toBe(false)
  })

  it('never uses a signing key whose row was tampered with', async () => {
    const { fx, client } = await setup()
    const [row] = await fx.rows('oauth_signing_keys')
    const { publicKey } = await generateKeyPair('ES256', { extractable: true })
    const { exportJWK } = await import('jose')
    const swapped = JSON.stringify(await exportJWK(publicKey))
    await fx.connection.run(
      unsafeRaw(
        'test tamper',
        sql`UPDATE oauth_signing_keys SET public_jwk = ${swapped} WHERE kid = ${String(row?.['kid'])}`,
      ),
    )
    fx.clock.advance(61_000)
    const response = await fx.post(
      '/oauth/token',
      { grant_type: 'client_credentials' },
      { basic: [client.id, client.secret] },
    )
    expect(response.status).toBe(500)
    expect(fx.logger.messages('error').join('\n')).toMatch(/integrity check/)
    expect(fx.logger.dump()).not.toContain('"d"')
  })
})
