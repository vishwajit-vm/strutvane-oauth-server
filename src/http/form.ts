/**
 * Reading a protocol request's form body safely (RFC-0031 §5.1).
 *
 * The protocol endpoints are answered by an `http.onRequest` hook, which runs before the
 * framework's router and its body limit, so this reader enforces everything itself:
 *
 * - **Type:** only `application/x-www-form-urlencoded` (RFC 6749 §3.2), by media-type essence;
 *   anything else is `415`.
 * - **Size:** a declared `Content-Length` over 16 KiB is refused before reading, and the stream is
 *   cut off as soon as it passes the cap (a client may lie about or omit the length): `413`.
 * - **Encoding:** strict UTF-8; invalid bytes are `400`.
 * - **Parameters:** each at most once (RFC 6749 §3.1, §3.2), each name and value capped; a
 *   repeated or oversized parameter is `400`, naming the parameter (never echoing its value).
 *
 * @module
 */
import { OAuthError } from '../errors.ts'

/** The largest form body read (RFC-0031 §5.1). */
export const MAX_BODY_BYTES = 16_384

/** The longest value of any one parameter (a JWT is at most 4 KiB). */
export const MAX_VALUE_LENGTH = 4_096

/** The most parameters one request may carry. */
export const MAX_PARAMETERS = 32

const NAME = /^[A-Za-z0-9_.:-]{1,64}$/

/**
 * The decoded parameters of a protocol request: one value each.
 *
 * @example
 * const form = await readForm(request)
 * form.get('grant_type') // 'client_credentials'
 */
export interface Form {
  get(name: string): string | undefined
  readonly size: number
}

/**
 * Read `request`'s body as a form (see the module docs).
 *
 * @throws OAuthError `oauth_unsupported_media_type`, `oauth_payload_too_large`,
 *   `oauth_malformed_request`, `oauth_duplicate_parameter`, `oauth_invalid_parameter`.
 * @example
 * const form = await readForm(request)
 */
export async function readForm(request: Request): Promise<Form> {
  const essence = (request.headers.get('content-type') ?? '').split(';')[0]?.trim().toLowerCase()
  if (essence !== 'application/x-www-form-urlencoded')
    throw new OAuthError('oauth_unsupported_media_type')
  const tooLarge = (): OAuthError =>
    new OAuthError('oauth_payload_too_large', { params: { max: MAX_BODY_BYTES } })
  const declared = request.headers.get('content-length')
  if (declared !== null && (!/^\d{1,15}$/.test(declared) || Number(declared) > MAX_BODY_BYTES))
    throw tooLarge()
  const bytes = await readCapped(request, MAX_BODY_BYTES, tooLarge)
  let text: string
  try {
    text = new TextDecoder('utf-8', { fatal: true }).decode(bytes)
  } catch {
    throw new OAuthError('oauth_malformed_request')
  }
  return parseForm(text)
}

/**
 * Parse a form-encoded string strictly (see the module docs). Exported for the fuzz tests.
 *
 * @throws OAuthError `oauth_malformed_request`, `oauth_duplicate_parameter`, `oauth_invalid_parameter`.
 * @example
 * parseForm('grant_type=client_credentials&scope=a%20b').get('scope') // 'a b'
 */
export function parseForm(text: string): Form {
  const values = new Map<string, string>()
  if (text !== '') {
    const pairs = text.split('&')
    if (pairs.length > MAX_PARAMETERS) throw new OAuthError('oauth_malformed_request')
    for (const pair of pairs) {
      if (pair === '') continue
      const eq = pair.indexOf('=')
      const name = decode(eq === -1 ? pair : pair.slice(0, eq))
      const value = decode(eq === -1 ? '' : pair.slice(eq + 1))
      if (!NAME.test(name)) throw new OAuthError('oauth_malformed_request')
      if (values.has(name)) throw new OAuthError('oauth_duplicate_parameter', { params: { name } })
      if (value.length > MAX_VALUE_LENGTH)
        throw new OAuthError('oauth_invalid_parameter', { params: { name } })
      values.set(name, value)
    }
  }
  return {
    get: (name) => values.get(name),
    size: values.size,
  }
}

/** `application/x-www-form-urlencoded` decoding: `+` is a space, then percent-decoding. */
function decode(part: string): string {
  try {
    return decodeURIComponent(part.replace(/\+/g, ' '))
  } catch {
    throw new OAuthError('oauth_malformed_request')
  }
}

async function readCapped(
  request: Request,
  max: number,
  tooLarge: () => OAuthError,
): Promise<Uint8Array> {
  if (request.body === null) return new Uint8Array()
  const reader = request.body.getReader()
  const chunks: Uint8Array[] = []
  let size = 0
  try {
    for (;;) {
      const { done, value } = await reader.read()
      if (done) break
      size += value.byteLength
      if (size > max) {
        await reader.cancel().catch(() => undefined)
        throw tooLarge()
      }
      chunks.push(value)
    }
  } finally {
    reader.releaseLock()
  }
  return Buffer.concat(chunks)
}
