import type { Env } from './env'

// Sessions, codes and email links are short-lived and worthless after a restore, so they are left out.
const TABLES = ['users', 'credentials', 'identities', 'legacy_ids', 'refresh_tokens'] as const
const KEEP_DAYS = 30
const DAY = 24 * 3600 * 1000

// Writes every table as JSON to R2 (private bucket: it holds password hashes) and keeps 30 days.
export async function backup(env: Pick<Env, 'DB' | 'BACKUPS'>, now: Date): Promise<string> {
  const tables: Record<string, unknown[]> = {}
  for (const table of TABLES) tables[table] = (await env.DB.prepare(`SELECT * FROM ${table}`).all()).results
  const key = `backups/${now.toISOString().slice(0, 10)}.json`
  await env.BACKUPS.put(key, JSON.stringify({ created_at: now.toISOString(), tables }), {
    httpMetadata: { contentType: 'application/json' },
  })

  const oldest = new Date(now.getTime() - KEEP_DAYS * DAY).toISOString().slice(0, 10)
  let cursor: string | undefined
  do {
    const list = await env.BACKUPS.list({ prefix: 'backups/', cursor })
    const old = list.objects.map((o) => o.key).filter((k) => (k.match(/^backups\/(\d{4}-\d{2}-\d{2})\.json$/)?.[1] ?? '9999') < oldest)
    if (old.length) await env.BACKUPS.delete(old)
    cursor = list.truncated ? list.cursor : undefined
  } while (cursor)
  return key
}

export async function purgeExpired(db: D1Database): Promise<void> {
  const now = Math.floor(Date.now() / 1000)
  await db.batch([
    db.prepare('DELETE FROM sessions WHERE expires_at <= ?').bind(now),
    db.prepare('DELETE FROM auth_codes WHERE expires_at <= ?').bind(now - 3600),
    db.prepare('DELETE FROM email_tokens WHERE expires_at <= ?').bind(now - 24 * 3600),
    db.prepare('DELETE FROM limits WHERE reset_at <= ?').bind(now),
    db.prepare('DELETE FROM refresh_tokens WHERE expires_at <= ? OR (revoked = 1 AND rotated_at IS NOT NULL AND rotated_at <= ?)').bind(now, now - 30 * 24 * 3600),
  ])
}
