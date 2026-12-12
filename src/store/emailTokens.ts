import { randomToken, sha256Hex } from '../lib/crypto'

export type Purpose = 'verify' | 'reset' | 'confirm'

const LIFETIME: Record<Purpose, number> = { verify: 24 * 3600, reset: 30 * 60, confirm: 24 * 3600 }

export type TokenRow = { user_id: string; return_to: string | null; subject: string | null; browser_hash: string | null }
export type TokenCheck = { ok: true; row: TokenRow } | { ok: false; reason: 'used' | 'expired' | 'invalid' }

const now = () => Math.floor(Date.now() / 1000)

// A new link of the same purpose replaces the older unused ones.
export async function issueEmailToken(
  db: D1Database,
  userId: string,
  purpose: Purpose,
  extra: { returnTo?: string; subject?: string; browserHash?: string } = {},
): Promise<string> {
  const token = randomToken()
  await db.batch([
    db.prepare('DELETE FROM email_tokens WHERE user_id = ? AND purpose = ? AND used = 0').bind(userId, purpose),
    db
      .prepare('INSERT INTO email_tokens (token_hash, user_id, purpose, return_to, subject, browser_hash, expires_at) VALUES (?, ?, ?, ?, ?, ?, ?)')
      .bind(await sha256Hex(token), userId, purpose, extra.returnTo ?? null, extra.subject ?? null, extra.browserHash ?? null, now() + LIFETIME[purpose]),
  ])
  return token
}

export async function peekEmailToken(db: D1Database, token: string, purpose: Purpose): Promise<TokenCheck> {
  if (!token) return { ok: false, reason: 'invalid' }
  const row = await db
    .prepare('SELECT user_id, return_to, subject, browser_hash, expires_at, used FROM email_tokens WHERE token_hash = ? AND purpose = ?')
    .bind(await sha256Hex(token), purpose)
    .first<TokenRow & { expires_at: number; used: number }>()
  if (!row) return { ok: false, reason: 'invalid' }
  if (row.used) return { ok: false, reason: 'used' }
  if (row.expires_at <= now()) return { ok: false, reason: 'expired' }
  return { ok: true, row: { user_id: row.user_id, return_to: row.return_to, subject: row.subject, browser_hash: row.browser_hash } }
}

// Marks the token used in one statement, so two clicks cannot both succeed.
export async function useEmailToken(db: D1Database, token: string, purpose: Purpose): Promise<TokenCheck> {
  if (!token) return { ok: false, reason: 'invalid' }
  const row = await db
    .prepare('UPDATE email_tokens SET used = 1 WHERE token_hash = ? AND purpose = ? AND used = 0 AND expires_at > ? RETURNING user_id, return_to, subject, browser_hash')
    .bind(await sha256Hex(token), purpose, now())
    .first<TokenRow>()
  return row ? { ok: true, row } : peekEmailToken(db, token, purpose)
}
