import { env } from 'cloudflare:test'
import { decodeProtectedHeader } from 'jose'
import { describe, expect, it } from 'vitest'
import { publicJwks, signJwt, verifyJwt } from '../src/lib/keys'

describe('signing keys', () => {
  it('jwks has no private part', async () => {
    const { keys } = await publicJwks(env)
    expect(keys.length).toBeGreaterThan(0)
    for (const key of keys) {
      expect(key).not.toHaveProperty('d')
      expect(key).toMatchObject({ kid: 'test-key-1', alg: 'ES256', use: 'sig', kty: 'EC', crv: 'P-256' })
    }
  })

  it('a signed token verifies for its audience only', async () => {
    const token = await signJwt(env, { sub: 'u1', aud: 'apps-site' }, 60)
    expect(decodeProtectedHeader(token)).toMatchObject({ alg: 'ES256', kid: 'test-key-1' })
    expect(await verifyJwt(env, token, 'apps-site')).toMatchObject({ sub: 'u1', iss: 'https://id.test' })
    expect(await verifyJwt(env, token, 'vnlf-social')).toBeNull()
  })

  it('an expired token is refused', async () => {
    const token = await signJwt(env, { sub: 'u1', aud: 'apps-site' }, -120)
    expect(await verifyJwt(env, token, 'apps-site')).toBeNull()
  })

  it('a token signed by an unknown kid is refused', async () => {
    const pair = (await crypto.subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-256' }, true, ['sign', 'verify'])) as CryptoKeyPair
    const other = { ...(await crypto.subtle.exportKey('jwk', pair.privateKey)), kid: 'other', alg: 'ES256' }
    const token = await signJwt({ ...env, SIGNING_KEYS: JSON.stringify([other]) }, { sub: 'u1', aud: 'apps-site' }, 60)
    expect(await verifyJwt(env, token, 'apps-site')).toBeNull()
  })
})
