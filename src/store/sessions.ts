import type { Context } from 'hono'
import { deleteCookie, getCookie, setCookie } from 'hono/cookie'
import type { Env } from '../env'
import { randomToken, sha256Hex } from '../lib/crypto'
import { type User, findById } from './users'

const COOKIE = 'vnlf_id'
const LIFETIME = 30 * 24 * 3600

const now = () => Math.floor(Date.now() / 1000)

export async function startSession(c: Context<{ Bindings: Env }>, userId: string): Promise<void> {
  const token = randomToken()
  const authTime = now()
  await c.env.DB.prepare('INSERT INTO sessions (id_hash, user_id, auth_time, expires_at) VALUES (?, ?, ?, ?)')
    .bind(await sha256Hex(token), userId, authTime, authTime + LIFETIME)
    .run()
  setCookie(c, COOKIE, token, { path: '/', httpOnly: true, secure: true, sameSite: 'Lax', maxAge: LIFETIME, prefix: 'host' })
}

// Hash of this browser's session cookie, to bind a flow to the session that started it.
export async function sessionHash(c: Context<{ Bindings: Env }>): Promise<string | null> {
  const token = getCookie(c, COOKIE, 'host')
  return token ? sha256Hex(token) : null
}

export async function currentUser(c: Context<{ Bindings: Env }>): Promise<{ user: User; auth_time: number } | null> {
  const token = getCookie(c, COOKIE, 'host')
  if (!token) return null
  const row = await c.env.DB.prepare('SELECT user_id, auth_time FROM sessions WHERE id_hash = ? AND expires_at > ?')
    .bind(await sha256Hex(token), now())
    .first<{ user_id: string; auth_time: number }>()
  if (!row) return null
  const user = await findById(c.env.DB, row.user_id)
  if (!user || user.status !== 'active') return null
  return { user, auth_time: row.auth_time }
}

export async function endSession(c: Context<{ Bindings: Env }>): Promise<void> {
  const token = getCookie(c, COOKIE, 'host')
  if (token) await c.env.DB.prepare('DELETE FROM sessions WHERE id_hash = ?').bind(await sha256Hex(token)).run()
  deleteCookie(c, COOKIE, { path: '/', secure: true, prefix: 'host' })
}

export async function endAllSessions(db: D1Database, userId: string): Promise<void> {
  await db.prepare('DELETE FROM sessions WHERE user_id = ?').bind(userId).run()
}

// Every browser session and every app's refresh token: after a reset or "sign out everywhere".
export async function signOutEverywhere(db: D1Database, userId: string): Promise<void> {
  await db.batch([
    db.prepare('DELETE FROM sessions WHERE user_id = ?').bind(userId),
    db.prepare('UPDATE refresh_tokens SET revoked = 1 WHERE user_id = ?').bind(userId),
  ])
}
