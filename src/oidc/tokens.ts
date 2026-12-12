import { findClient } from '../clients'
import type { Env } from '../env'
import { legacyIdOf } from '../store/users'
import { signJwt } from '../lib/keys'
import type { User } from '../store/users'

export const ACCESS_TTL = 900
export const ID_TTL = 900
export const SCOPES = ['openid', 'email', 'profile', 'offline_access'] as const

export function hasScope(scope: string, name: string): boolean {
  return scope.split(' ').includes(name)
}

// Claims a client may see for this scope.
export function userClaims(user: User, scope: string): Record<string, unknown> {
  const claims: Record<string, unknown> = { sub: user.id }
  if (hasScope(scope, 'email')) Object.assign(claims, { email: user.email, email_verified: user.email_verified })
  if (hasScope(scope, 'profile')) Object.assign(claims, { name: user.display_name, preferred_username: user.username ?? undefined })
  return claims
}

export async function issueTokens(
  env: Env,
  p: { user: User; clientId: string; scope: string; nonce?: string | null; authTime: number },
): Promise<{ access_token: string; id_token: string; token_type: 'Bearer'; expires_in: number; scope: string }> {
  const source = findClient(env, p.clientId)?.legacySource
  const legacyId = source ? await legacyIdOf(env.DB, p.user.id, source) : null
  const claims = { ...userClaims(p.user, p.scope), ...(legacyId ? { legacy_id: legacyId } : {}) }
  const access_token = await signJwt(env, { ...claims, aud: p.clientId, client_id: p.clientId, scope: p.scope }, ACCESS_TTL, 'at+jwt')
  const id_token = await signJwt(
    env,
    { ...claims, aud: p.clientId, azp: p.clientId, auth_time: p.authTime, ...(p.nonce ? { nonce: p.nonce } : {}) },
    ID_TTL,
  )
  return { access_token, id_token, token_type: 'Bearer', expires_in: ACCESS_TTL, scope: p.scope }
}
