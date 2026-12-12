import { env } from 'cloudflare:test'
import { describe, expect, it } from 'vitest'
import { backup, purgeExpired } from '../src/backup'
import { Browser, makeUser } from './helpers'

describe('daily backup', () => {
  it("backup writes today's file with users and credentials, without sessions", async () => {
    const user = await makeUser({ password: 'mat-khau-123' })
    await new Browser().post('/login', { identifier: user.email, password: 'mat-khau-123' })
    const key = await backup(env, new Date('2026-12-12T03:17:00Z'))
    expect(key).toBe('backups/2026-12-12.json')
    const data = (await (await env.BACKUPS.get(key))!.json()) as { tables: Record<string, Record<string, unknown>[]> }
    expect(data.tables.users.some((u) => u.id === user.id)).toBe(true)
    expect(data.tables.credentials.some((c) => c.user_id === user.id)).toBe(true)
    expect(Object.keys(data.tables).sort()).toEqual(['credentials', 'identities', 'legacy_ids', 'refresh_tokens', 'users'])
  })

  it('backups older than 30 days are deleted', async () => {
    await env.BACKUPS.put('backups/2026-11-01.json', '{}')
    await env.BACKUPS.put('backups/2026-11-20.json', '{}')
    await backup(env, new Date('2026-12-12T03:17:00Z'))
    expect(await env.BACKUPS.head('backups/2026-11-01.json')).toBeNull()
    expect(await env.BACKUPS.head('backups/2026-11-20.json')).not.toBeNull()
  })

  // Email links stay a day after they expire, so a late click says "expired" rather than "not right".
  it('expired sessions, codes and links are removed', async () => {
    const user = await makeUser()
    const old = Math.floor(Date.now() / 1000) - 10
    await env.DB.batch([
      env.DB.prepare('INSERT INTO sessions (id_hash, user_id, auth_time, expires_at) VALUES (?, ?, ?, ?)').bind('s-old', user.id, old, old),
      env.DB.prepare('INSERT INTO sessions (id_hash, user_id, auth_time, expires_at) VALUES (?, ?, ?, ?)').bind('s-live', user.id, old, old + 3600),
      env.DB.prepare("INSERT INTO email_tokens (token_hash, user_id, purpose, expires_at) VALUES ('e-old', ?, 'verify', ?)").bind(user.id, old - 2 * 24 * 3600),
      env.DB.prepare("INSERT INTO email_tokens (token_hash, user_id, purpose, expires_at) VALUES ('e-late', ?, 'verify', ?)").bind(user.id, old),
    ])
    await purgeExpired(env.DB)
    const { results } = await env.DB.prepare('SELECT id_hash FROM sessions WHERE user_id = ?').bind(user.id).all()
    expect(results.map((r) => r.id_hash)).toEqual(['s-live'])
    expect(await env.DB.prepare("SELECT 1 FROM email_tokens WHERE token_hash = 'e-old'").first()).toBeNull()
    expect(await env.DB.prepare("SELECT 1 FROM email_tokens WHERE token_hash = 'e-late'").first()).not.toBeNull()
  })
})
