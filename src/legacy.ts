import type { Env } from './env'
import { hashPassword, newSalt } from './lib/crypto'
import { signJwt } from './lib/keys'

export type LegacyAnswer = 'ok' | 'wrong' | 'unreachable'

// argon2id with 64 MiB per check does not fit the Workers free plan, so VNLF Social checks its own
// hashes (design §2.2). It trusts the ask by a token signed with this service's OIDC key, for this one
// VNLF user and 60 s, with its own type; it checks it against /jwks.json, so no secret is shared.
// Anything but a clear yes or no is "unreachable".
export async function checkLegacyPassword(env: Env, legacyId: string, password: string): Promise<LegacyAnswer> {
  const url = `${env.VNLF_SOCIAL_URL}/api/internal/vnlf-id/verify-password`
  try {
    const token = await signJwt(env, { sub: legacyId, aud: url, jti: crypto.randomUUID() }, 60, 'vnlf-verify+jwt')
    const res = await fetch(url, {
      method: 'POST',
      headers: { authorization: `Bearer ${token}`, 'content-type': 'application/json' },
      body: JSON.stringify({ legacy_id: legacyId, password }),
      signal: AbortSignal.timeout(5000),
    })
    if (!res.ok) return 'unreachable'
    const body = (await res.json()) as { ok?: unknown }
    return body.ok === true ? 'ok' : body.ok === false ? 'wrong' : 'unreachable'
  } catch {
    return 'unreachable'
  }
}

export async function vnlfLegacyId(db: D1Database, userId: string): Promise<string | null> {
  const row = await db.prepare("SELECT legacy_id FROM legacy_ids WHERE source = 'vnlf' AND user_id = ?").bind(userId).first<{ legacy_id: string }>()
  return row?.legacy_id ?? null
}

// The VNLF password was right: keep it here as PBKDF2, in the same row, with the same email check.
export async function moveLegacyPassword(db: D1Database, userId: string, password: string): Promise<void> {
  const salt = newSalt()
  await db
    .prepare("UPDATE credentials SET kind = 'pbkdf2', hash = ?, salt = ? WHERE user_id = ? AND source = 'vnlf' AND kind = 'argon2id_legacy'")
    .bind(await hashPassword(password, salt), salt, userId)
    .run()
}
