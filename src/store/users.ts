import { hashPassword, newSalt } from '../lib/crypto'

export type User = {
  id: string
  email: string
  email_verified: boolean
  username: string | null
  display_name: string
  status: 'active' | 'disabled'
}

export type Credential = {
  source: 'apps' | 'vnlf' | 'vnlf_id'
  kind: 'pbkdf2' | 'argon2id_legacy'
  hash: string
  salt: string
  needs_email_check: boolean
}

export type Identity = {
  provider: 'google' | 'discord'
  provider_user_id: string
  user_id: string
  email: string | null
  needs_email_check: boolean
}

export class EmailTaken extends Error {
  constructor() {
    super('email taken')
  }
}

type UserRow = Omit<User, 'email_verified'> & { email_verified: number }

const USER_COLUMNS = 'id, email, email_verified, username, display_name, status'

function toUser(row: UserRow | null): User | null {
  return row ? { ...row, email_verified: row.email_verified === 1 } : null
}

// Both sites already trim and lowercase emails; usernames follow VNLF Social's rule, which is the same.
export function normalize(identifier: string): string {
  return identifier.trim().toLowerCase()
}

export async function findByLogin(db: D1Database, identifier: string): Promise<User | null> {
  const key = normalize(identifier)
  if (!key) return null
  const column = key.includes('@') ? 'email' : 'username'
  return toUser(await db.prepare(`SELECT ${USER_COLUMNS} FROM users WHERE ${column} = ?`).bind(key).first<UserRow>())
}

export async function findById(db: D1Database, id: string): Promise<User | null> {
  return toUser(await db.prepare(`SELECT ${USER_COLUMNS} FROM users WHERE id = ?`).bind(id).first<UserRow>())
}

export async function findByEmail(db: D1Database, email: string): Promise<User | null> {
  return toUser(await db.prepare(`SELECT ${USER_COLUMNS} FROM users WHERE email = ?`).bind(normalize(email)).first<UserRow>())
}

export async function createUser(
  db: D1Database,
  input: { email: string; display_name: string; password?: string; email_verified?: boolean },
): Promise<User> {
  const id = crypto.randomUUID()
  const email = normalize(input.email)
  const statements = [
    db
      .prepare('INSERT INTO users (id, email, email_verified, display_name) VALUES (?, ?, ?, ?)')
      .bind(id, email, input.email_verified ? 1 : 0, input.display_name.trim()),
  ]
  if (input.password !== undefined) {
    const salt = newSalt()
    statements.push(
      db
        .prepare("INSERT INTO credentials (user_id, source, kind, hash, salt) VALUES (?, 'vnlf_id', 'pbkdf2', ?, ?)")
        .bind(id, await hashPassword(input.password, salt), salt),
    )
  }
  try {
    await db.batch(statements)
  } catch (err) {
    if (String(err).includes('UNIQUE') && String(err).includes('users.email')) throw new EmailTaken()
    throw err
  }
  return (await findById(db, id))!
}

// A new password set here (reset, or a future "change password") replaces every password the account had.
export async function setPassword(db: D1Database, userId: string, password: string): Promise<void> {
  const salt = newSalt()
  const hash = await hashPassword(password, salt)
  await db.batch([
    db.prepare('DELETE FROM credentials WHERE user_id = ?').bind(userId),
    db
      .prepare("INSERT INTO credentials (user_id, source, kind, hash, salt) VALUES (?, 'vnlf_id', 'pbkdf2', ?, ?)")
      .bind(userId, hash, salt),
    db.prepare("UPDATE users SET updated_at = datetime('now') WHERE id = ?").bind(userId),
  ])
}

export async function credentialsOf(db: D1Database, userId: string): Promise<Credential[]> {
  const { results } = await db
    .prepare("SELECT source, kind, hash, salt, needs_email_check FROM credentials WHERE user_id = ? ORDER BY CASE source WHEN 'vnlf_id' THEN 0 WHEN 'apps' THEN 1 ELSE 2 END")
    .bind(userId)
    .all<Omit<Credential, 'needs_email_check'> & { needs_email_check: number }>()
  return results.map((r) => ({ ...r, needs_email_check: r.needs_email_check === 1 }))
}

// The mailbox owner confirmed the address. This does not prove the sign-in ways the merge marked
// needs_email_check: those came from VNLF Social, which never checked emails, so they may belong to
// someone else. Each is cleared only by clearEmailCheck, after its own user confirms in the same browser.
export async function markEmailVerified(db: D1Database, userId: string): Promise<void> {
  await db.prepare("UPDATE users SET email_verified = 1, updated_at = datetime('now') WHERE id = ?").bind(userId).run()
}

// subject: 'credential:<source>' or 'identity:<provider>:<provider_user_id>'
export async function clearEmailCheck(db: D1Database, userId: string, subject: string): Promise<void> {
  const [what, a, ...rest] = subject.split(':')
  if (what === 'credential') {
    await db.prepare('UPDATE credentials SET needs_email_check = 0 WHERE user_id = ? AND source = ?').bind(userId, a).run()
  } else if (what === 'identity') {
    await db
      .prepare('UPDATE identities SET needs_email_check = 0 WHERE user_id = ? AND provider = ? AND provider_user_id = ?')
      .bind(userId, a, rest.join(':'))
      .run()
  }
}

export async function linkIdentity(
  db: D1Database,
  input: { provider: Identity['provider']; provider_user_id: string; user_id: string; email: string | null; needs_email_check?: boolean },
): Promise<void> {
  await db
    .prepare('INSERT INTO identities (provider, provider_user_id, user_id, email, needs_email_check) VALUES (?, ?, ?, ?, ?)')
    .bind(input.provider, input.provider_user_id, input.user_id, input.email, input.needs_email_check ? 1 : 0)
    .run()
}

export async function findIdentity(db: D1Database, provider: Identity['provider'], providerUserId: string): Promise<Identity | null> {
  const row = await db
    .prepare('SELECT provider, provider_user_id, user_id, email, needs_email_check FROM identities WHERE provider = ? AND provider_user_id = ?')
    .bind(provider, providerUserId)
    .first<Omit<Identity, 'needs_email_check'> & { needs_email_check: number }>()
  return row ? { ...row, needs_email_check: row.needs_email_check === 1 } : null
}

export async function legacyIdOf(db: D1Database, userId: string, source: 'apps' | 'vnlf'): Promise<string | null> {
  const row = await db.prepare('SELECT legacy_id FROM legacy_ids WHERE user_id = ? AND source = ? LIMIT 1').bind(userId, source).first<{ legacy_id: string }>()
  return row?.legacy_id ?? null
}

export async function legacyUser(db: D1Database, source: 'apps' | 'vnlf', legacyId: string): Promise<User | null> {
  return toUser(
    await db
      .prepare(`SELECT ${USER_COLUMNS.split(', ').map((c) => `u.${c}`).join(', ')} FROM legacy_ids l JOIN users u ON u.id = l.user_id WHERE l.source = ? AND l.legacy_id = ?`)
      .bind(source, legacyId)
      .first<UserRow>(),
  )
}
