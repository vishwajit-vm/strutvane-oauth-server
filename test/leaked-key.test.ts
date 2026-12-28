/**
 * Defence in depth when a signing key has leaked (RFC-0031 §5.4 step 5): a token signed with our
 * own key but with forged claims can't add scopes or move to another tenant, even while the
 * client's real traffic keeps the grant check cached; and verification only audits tokens we
 * signed, so unsigned garbage can't flood the audit trail.
 */
import { EncrypterToken } from '@strutvane/framework'
import { describe, expect, it } from 'vitest'
import { type AccessTokenClaims, signAccessToken } from '../src/access-token.ts'
import { Db, type DbConnection } from '../src/db.ts'
import { KeyRing } from '../src/keys/key-ring.ts'
import { KeyStore } from '../src/keys/key-store.ts'
import { encrypterSealer } from '../src/keys/sealer.ts'
import { ISSUER, oauthApp, TENANT_A } from './helpers/app.ts'

async function setup() {
  const fx = await oauthApp()
  const client = await fx.client({ scopes: ['invoices:read'] })
  const jwt = await fx.token(client)
  const claims = JSON.parse(
    Buffer.from(jwt.split('.')[1] ?? '', 'base64url').toString('utf8'),
  ) as Record<string, unknown>
  // The app's own signing key, read the way the provider reads it: what an attacker with the
  // key could sign.
  const ring = new KeyRing({
    alg: 'ES256',
    store: new KeyStore(new Db(() => fx.connection as unknown as DbConnection)),
    sealer: encrypterSealer(() => fx.app.make(EncrypterToken)),
    log: fx.logger,
    maxLifetimeMs: 3_600_000,
  })
  const forge = async (
    override: Partial<Pick<AccessTokenClaims, 'scopes' | 'tenant'>>,
  ): Promise<string> =>
    (
      await fx.inApp(() =>
        signAccessToken(
          {
            sub: String(claims['sub']),
            clientId: String(claims['client_id']),
            scopes: ['invoices:read'],
            gid: String(claims['gid']),
            tenant: undefined,
            ...override,
          },
          { ring, issuer: ISSUER, audience: ISSUER, ttlSeconds: 600, now: fx.clock.now() },
        ),
      )
    ).token
  const verify = (token: string) => fx.inApp(() => fx.server().verifyAccessToken(token))
  return { fx, jwt, forge, verify, clientId: client.id }
}

describe('a token forged with a leaked signing key', () => {
  it('keeps only the scopes its grant and client allow', async () => {
    const { forge, verify } = await setup()
    const forged = await forge({ scopes: ['invoices:read', 'invoices:write', 'admin:users'] })
    expect(await verify(forged)).toMatchObject({ scopes: ['invoices:read'] })
  })

  it('cannot move to another tenant, even while the grant check is cached', async () => {
    const { jwt, forge, verify } = await setup()
    // The real token warms the 30 s cache for this grant first.
    expect(await verify(jwt)).not.toBeNull()
    expect(await verify(await forge({ tenant: TENANT_A }))).toBeNull()
    // And on a cold cache too.
    const cold = await setup()
    expect(await cold.verify(await cold.forge({ tenant: TENANT_A }))).toBeNull()
  })
})

describe('auditing of rejected tokens', () => {
  it('audits only tokens we signed, never unsigned garbage', async () => {
    const { fx, jwt, verify, clientId } = await setup()
    const rejected = () =>
      fx.logger.messages('info').filter((m) => m.includes('oauth.token.rejected')).length
    for (let i = 0; i < 50; i++) expect(await verify(`x${i}.y.z`)).toBeNull()
    expect(rejected()).toBe(0)
    const [h, p] = jwt.split('.') as [string, string, string]
    expect(await verify(`${h}.${p}.AAAA`)).toBeNull()
    expect(rejected()).toBe(0)
    // A genuine token refused after its signature checked out is audited.
    await fx.inApp(() => fx.server().clients.revoke(clientId))
    expect(await verify(jwt)).toBeNull()
    expect(rejected()).toBe(1)
  })
})
