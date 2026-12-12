import { randomToken, sha256Hex } from '../lib/crypto'

export type CodeRow = {
  client_id: string
  user_id: string
  redirect_uri: string
  code_challenge: string
  nonce: string | null
  scope: string
  auth_time: number
}

const CODE_LIFETIME = 60
const now = () => Math.floor(Date.now() / 1000)

export async function issueCode(db: D1Database, row: CodeRow): Promise<string> {
  const code = randomToken()
  await db
    .prepare('INSERT INTO auth_codes (code_hash, client_id, user_id, redirect_uri, code_challenge, nonce, scope, auth_time, expires_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)')
    .bind(await sha256Hex(code), row.client_id, row.user_id, row.redirect_uri, row.code_challenge, row.nonce, row.scope, row.auth_time, now() + CODE_LIFETIME)
    .run()
  return code
}

// Single use: the row is marked in the same statement that reads it.
export async function useCode(db: D1Database, code: string): Promise<CodeRow | null> {
  if (!code) return null
  return db
    .prepare('UPDATE auth_codes SET used = 1 WHERE code_hash = ? AND used = 0 AND expires_at > ? RETURNING client_id, user_id, redirect_uri, code_challenge, nonce, scope, auth_time')
    .bind(await sha256Hex(code), now())
    .first<CodeRow>()
}
