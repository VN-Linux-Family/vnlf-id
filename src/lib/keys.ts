import { type JWK, type JWTPayload, SignJWT, createLocalJWKSet, importJWK, jwtVerify } from 'jose'
import type { Env } from '../env'

type PrivateJwk = JWK & { kid: string }

function privateKeys(env: Pick<Env, 'SIGNING_KEYS'>): PrivateJwk[] {
  const keys = JSON.parse(env.SIGNING_KEYS) as PrivateJwk[]
  if (!Array.isArray(keys) || keys.length === 0) throw new Error('SIGNING_KEYS holds no key')
  return keys
}

// Public halves of every key, newest first: the current key and, during a rotation, the previous one.
export async function publicJwks(env: Pick<Env, 'SIGNING_KEYS'>): Promise<{ keys: JWK[] }> {
  return {
    keys: privateKeys(env).map(({ kty, crv, x, y, kid }) => ({ kty, crv, x, y, kid, alg: 'ES256', use: 'sig' })),
  }
}

export async function signJwt(
  env: Pick<Env, 'SIGNING_KEYS' | 'ISSUER'>,
  claims: Record<string, unknown>,
  ttlSeconds: number,
  typ = 'JWT',
): Promise<string> {
  const [current] = privateKeys(env)
  const key = await importJWK({ ...current, alg: 'ES256' }, 'ES256')
  const now = Math.floor(Date.now() / 1000)
  return new SignJWT(claims as JWTPayload)
    .setProtectedHeader({ alg: 'ES256', kid: current.kid, typ })
    .setIssuer(env.ISSUER)
    .setIssuedAt(now)
    .setExpirationTime(now + ttlSeconds)
    .sign(key)
}

export async function verifyJwt(
  env: Pick<Env, 'SIGNING_KEYS' | 'ISSUER'>,
  token: string,
  audience: string | string[],
  typ?: string,
): Promise<JWTPayload | null> {
  try {
    const jwks = createLocalJWKSet(await publicJwks(env))
    const { payload } = await jwtVerify(token, jwks, { issuer: env.ISSUER, audience, algorithms: ['ES256'], ...(typ ? { typ } : {}) })
    return payload
  } catch {
    return null
  }
}
