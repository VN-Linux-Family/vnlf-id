import { env } from 'cloudflare:test'
import { createUser } from '../src/store/users'

let n = 0

// A fresh account with a unique email; extra columns are set straight in D1.
export async function makeUser(over: { email?: string; password?: string; username?: string; verified?: boolean } = {}) {
  n += 1
  const user = await createUser(env.DB, {
    email: over.email ?? `user${n}-${crypto.randomUUID().slice(0, 8)}@example.com`,
    display_name: `Người dùng ${n}`,
    password: over.password ?? 'mat-khau-123',
  })
  if (over.username) await env.DB.prepare('UPDATE users SET username = ? WHERE id = ?').bind(over.username, user.id).run()
  if (over.verified) await env.DB.prepare('UPDATE users SET email_verified = 1 WHERE id = ?').bind(user.id).run()
  return { ...user, username: over.username ?? null, email_verified: !!over.verified }
}
