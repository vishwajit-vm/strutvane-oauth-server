/**
 * The parsers on untrusted input, with fuzzing: the form reader, scope lists, client credentials
 * formats, Basic credentials and addresses for rate limiting. Every parser either returns a value
 * or throws an `OAuthError`, never anything else, and never echoes input it refused.
 */
import * as fc from 'fast-check'
import { describe, expect, it } from 'vitest'
import { presentedCredentials } from '../src/client-auth.ts'
import {
  isClientId,
  isClientSecret,
  newClientId,
  newClientSecret,
  randomBase62,
  secretHint,
} from '../src/credentials.ts'
import { isOAuthError } from '../src/errors.ts'
import { MAX_BODY_BYTES, parseForm, readForm } from '../src/http/form.ts'
import { addressBucket } from '../src/limiter.ts'
import { MAX_SCOPES, parseScope } from '../src/scopes.ts'

const form = (
  body: string | Uint8Array,
  type = 'application/x-www-form-urlencoded',
  extra: Record<string, string> = {},
): Request =>
  new Request('http://localhost/oauth/token', {
    method: 'POST',
    headers: { 'content-type': type, ...extra },
    body,
  })

const reasonOf = async (work: () => unknown): Promise<string> => {
  try {
    await work()
  } catch (error) {
    if (isOAuthError(error)) return error.reason
    throw error
  }
  return 'ok'
}

describe('form reader', () => {
  it('reads a strict form', async () => {
    const parsed = await readForm(
      form(
        'grant_type=client_credentials&scope=a+b%20c',
        'Application/X-WWW-Form-Urlencoded; charset=UTF-8',
      ),
    )
    expect(parsed.get('grant_type')).toBe('client_credentials')
    expect(parsed.get('scope')).toBe('a b c')
    expect(parsed.size).toBe(2)
    expect(
      (
        await readForm(
          new Request('http://x', {
            method: 'POST',
            headers: { 'content-type': 'application/x-www-form-urlencoded' },
          }),
        )
      ).size,
    ).toBe(0)
  })

  it('refuses other types, oversized and invalid bodies, duplicates and bad names', async () => {
    expect(await reasonOf(() => readForm(form('{}', 'application/json')))).toBe(
      'oauth_unsupported_media_type',
    )
    expect(
      await reasonOf(() =>
        readForm(
          form('a=1', 'application/x-www-form-urlencoded', { 'content-length': '99999999' }),
        ),
      ),
    ).toBe('oauth_payload_too_large')
    expect(await reasonOf(() => readForm(form(`a=${'x'.repeat(MAX_BODY_BYTES)}`)))).toBe(
      'oauth_payload_too_large',
    )
    expect(await reasonOf(() => readForm(form(new Uint8Array([0x61, 0x3d, 0xff]))))).toBe(
      'oauth_malformed_request',
    )
    expect(await reasonOf(() => parseForm('a=1&a=2'))).toBe('oauth_duplicate_parameter')
    expect(await reasonOf(() => parseForm('a=%zz'))).toBe('oauth_malformed_request')
    expect(await reasonOf(() => parseForm('<script>=1'))).toBe('oauth_malformed_request')
    expect(await reasonOf(() => parseForm(`a=${'x'.repeat(5000)}`))).toBe('oauth_invalid_parameter')
    expect(
      await reasonOf(() => parseForm(Array.from({ length: 40 }, (_, i) => `p${i}=1`).join('&'))),
    ).toBe('oauth_malformed_request')
  })

  it('never throws anything but an OAuthError, whatever the input (fuzz)', async () => {
    await fc.assert(
      fc.property(fc.string({ maxLength: 300 }), (text) => {
        try {
          const parsed = parseForm(text)
          expect(parsed.size).toBeLessThanOrEqual(32)
        } catch (error) {
          expect(isOAuthError(error)).toBe(true)
        }
      }),
      { numRuns: 500 },
    )
  })
})

describe('scope lists', () => {
  it('splits, dedupes and refuses malformed lists', async () => {
    expect(parseScope(undefined)).toEqual([])
    expect(parseScope(' a  b a ')).toEqual(['a', 'b'])
    expect(await reasonOf(() => parseScope('a "b"'))).toBe('oauth_invalid_scope')
    expect(await reasonOf(() => parseScope('x'.repeat(2000)))).toBe('oauth_invalid_scope')
    expect(
      await reasonOf(() =>
        parseScope(Array.from({ length: MAX_SCOPES + 1 }, (_, i) => `s${i}`).join(' ')),
      ),
    ).toBe('oauth_invalid_scope')
  })

  it('returns valid unique scope tokens or an OAuthError (fuzz)', async () => {
    await fc.assert(
      fc.property(fc.string({ maxLength: 200 }), (text) => {
        try {
          const scopes = parseScope(text)
          expect(new Set(scopes).size).toBe(scopes.length)
          for (const scope of scopes) expect(scope).toMatch(/^[\x21\x23-\x5b\x5d-\x7e]+$/)
        } catch (error) {
          expect(isOAuthError(error)).toBe(true)
        }
      }),
      { numRuns: 500 },
    )
  })
})

describe('client credentials formats', () => {
  it('makes well-formed ids and checksummed secrets', () => {
    const id = newClientId()
    const secret = newClientSecret()
    expect(id).toMatch(/^svc_[0-9A-Za-z]{22}$/)
    expect(secret).toMatch(/^svcs_[0-9A-Za-z]{49}$/)
    expect(isClientId(id)).toBe(true)
    expect(isClientSecret(secret)).toBe(true)
    expect(secretHint(secret)).toBe(secret.slice(-4))
    // A one-character change breaks the checksum.
    const flipped = `${secret.slice(0, 10)}${secret[10] === 'a' ? 'b' : 'a'}${secret.slice(11)}`
    expect(isClientSecret(flipped)).toBe(false)
    expect(randomBase62(64)).toMatch(/^[0-9A-Za-z]{64}$/)
  })

  it('accepts nothing random as a secret or id (fuzz)', async () => {
    await fc.assert(
      fc.property(fc.string({ maxLength: 80 }), (text) => {
        expect(isClientSecret(`svcs_${text}`)).toBe(false)
        if (!/^[0-9A-Za-z]{22}$/.test(text)) expect(isClientId(`svc_${text}`)).toBe(false)
      }),
      { numRuns: 500 },
    )
  })
})

describe('Basic credentials', () => {
  const req = (authorization: string): Request =>
    new Request('http://x', { method: 'POST', headers: { authorization } })

  it('decodes form-encoded Basic credentials and refuses malformed ones', async () => {
    const encoded = Buffer.from('svc_a%3Ab:p%25w').toString('base64')
    expect(presentedCredentials(req(`Basic ${encoded}`), parseForm(''))).toEqual({
      clientId: 'svc_a:b',
      secret: 'p%w',
      viaHeader: true,
    })
    for (const header of [
      'Bearer x',
      'Basic',
      `Basic ${Buffer.from('nocolon').toString('base64')}`,
      'Basic !!!!',
    ])
      expect(await reasonOf(() => presentedCredentials(req(header), parseForm('')))).toBe(
        'oauth_client_auth_failed',
      )
    const both = parseForm('client_secret=x')
    expect(await reasonOf(() => presentedCredentials(req(`Basic ${encoded}`), both))).toBe(
      'oauth_client_auth_ambiguous',
    )
    expect(
      await reasonOf(() =>
        presentedCredentials(req(`Basic ${encoded}`), parseForm('client_id=svc_other')),
      ),
    ).toBe('oauth_client_auth_failed')
  })

  it('never throws anything but an OAuthError (fuzz)', async () => {
    await fc.assert(
      fc.property(fc.string({ maxLength: 120 }), (text) => {
        try {
          presentedCredentials(req(`Basic ${Buffer.from(text).toString('base64')}`), parseForm(''))
        } catch (error) {
          expect(isOAuthError(error)).toBe(true)
        }
      }),
      { numRuns: 300 },
    )
  })
})

describe('address buckets', () => {
  it('groups IPv6 by /64 and unknown addresses together', () => {
    expect(addressBucket('203.0.113.9')).toBe('203.0.113.9')
    expect(addressBucket('::ffff:203.0.113.9')).toBe('203.0.113.9')
    expect(addressBucket('2001:db8:1:2:3:4:5:6')).toBe('2001:db8:1:2::/64')
    expect(addressBucket('[2001:db8:1:2::9]')).toBe('2001:db8:1:2::/64')
    expect(addressBucket('2001:db8::1')).toBe('2001:db8:0:0::/64')
    for (const bad of [undefined, '', 'evil', '1:2:3', '::1::2', 'zz::1'])
      expect(addressBucket(bad)).toBe('unknown')
  })

  it('always returns a short bucket (fuzz)', async () => {
    await fc.assert(
      fc.property(fc.string({ maxLength: 60 }), (text) => {
        expect(addressBucket(text).length).toBeLessThanOrEqual(45)
      }),
      { numRuns: 500 },
    )
  })
})
