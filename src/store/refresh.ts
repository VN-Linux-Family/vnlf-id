import { randomToken, sha256Hex } from '../lib/crypto'

export const REFRESH_LIFETIME = 30 * 24 * 3600
// Two App Center processes may refresh with the same token at the same moment; the second one,
// within this many seconds, gets its own pair instead of signing the person out.
export const REUSE_GRACE = 30

type Row = {
  id_hash: string
  family_id: string
  client_id: string
  user_id: string
  scope: string
  auth_time: number
  expires_at: number
  rotated_at: number | null
  revoked: number
}

export type Rotated = { user_id: string; scope: string; auth_time: number; token: string }

const nowSeconds = () => Math.floor(Date.now() / 1000)

export async function issueRefresh(
  db: D1Database,
  p: { client_id: string; user_id: string; scope: string; auth_time: number; family_id?: string },
  now = nowSeconds(),
): Promise<string> {
  const token = randomToken()
  await db
    .prepare('INSERT INTO refresh_tokens (id_hash, family_id, client_id, user_id, scope, auth_time, expires_at) VALUES (?, ?, ?, ?, ?, ?, ?)')
    .bind(await sha256Hex(token), p.family_id ?? crypto.randomUUID(), p.client_id, p.user_id, p.scope, p.auth_time, now + REFRESH_LIFETIME)
    .run()
  return token
}

export async function revokeFamily(db: D1Database, familyId: string): Promise<void> {
  await db.prepare('UPDATE refresh_tokens SET revoked = 1 WHERE family_id = ?').bind(familyId).run()
}

export async function rotateRefresh(db: D1Database, token: string, clientId: string, now = nowSeconds()): Promise<Rotated | 'invalid' | 'reused'> {
  if (!token) return 'invalid'
  const hash = await sha256Hex(token)
  const row = await db.prepare('SELECT * FROM refresh_tokens WHERE id_hash = ?').bind(hash).first<Row>()
  if (!row || row.client_id !== clientId || row.revoked || row.expires_at <= now) return 'invalid'

  const claimed = await db.prepare('UPDATE refresh_tokens SET rotated_at = ? WHERE id_hash = ? AND rotated_at IS NULL').bind(now, hash).run()
  const firstUse = claimed.meta.changes === 1
  if (!firstUse && now - (row.rotated_at ?? now) > REUSE_GRACE) {
    await revokeFamily(db, row.family_id)
    return 'reused'
  }
  const next = await issueRefresh(db, { client_id: row.client_id, user_id: row.user_id, scope: row.scope, auth_time: row.auth_time, family_id: row.family_id }, now)
  if (firstUse) await db.prepare('UPDATE refresh_tokens SET next_hash = ? WHERE id_hash = ?').bind(await sha256Hex(next), hash).run()
  return { user_id: row.user_id, scope: row.scope, auth_time: row.auth_time, token: next }
}

export async function familyOf(db: D1Database, token: string, clientId: string): Promise<string | null> {
  const row = await db.prepare('SELECT family_id, client_id FROM refresh_tokens WHERE id_hash = ?').bind(await sha256Hex(token)).first<{ family_id: string; client_id: string }>()
  return row && row.client_id === clientId ? row.family_id : null
}
