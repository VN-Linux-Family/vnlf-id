import { env } from 'cloudflare:test'
import { describe, expect, it } from 'vitest'
import {
  EmailTaken,
  clearEmailCheck,
  createUser,
  credentialsOf,
  findById,
  findByLogin,
  findIdentity,
  legacyUser,
  linkIdentity,
  markEmailVerified,
  setPassword,
} from '../src/store/users'
import { makeUser } from './helpers'

describe('user store', () => {
  it('login finds an account by email or username whatever the spaces and case', async () => {
    const user = await makeUser({ email: 'lan@example.com', username: 'lananh' })
    expect((await findByLogin(env.DB, '  Lan@Example.COM '))?.id).toBe(user.id)
    expect((await findByLogin(env.DB, '  LanAnh '))?.id).toBe(user.id)
    expect(await findByLogin(env.DB, 'lan@example.cóm')).toBeNull()
  })

  it('createUser refuses a taken email', async () => {
    await makeUser({ email: 'taken@example.com' })
    await expect(
      createUser(env.DB, { email: ' Taken@Example.com', display_name: 'X', password: 'mat-khau-123' }),
    ).rejects.toBeInstanceOf(EmailTaken)
  })

  it('a new account has one pbkdf2 credential and an unconfirmed email', async () => {
    const user = await makeUser()
    expect((await findById(env.DB, user.id))?.email_verified).toBe(false)
    const creds = await credentialsOf(env.DB, user.id)
    expect(creds.map((c) => c.kind)).toEqual(['pbkdf2'])
  })

  it('markEmailVerified confirms the email but leaves unproven sign-in ways unproven', async () => {
    const user = await makeUser()
    await env.DB.prepare('UPDATE credentials SET needs_email_check = 1 WHERE user_id = ?').bind(user.id).run()
    await linkIdentity(env.DB, { provider: 'discord', provider_user_id: 'd-1', user_id: user.id, email: user.email, needs_email_check: true })
    await markEmailVerified(env.DB, user.id)
    expect((await findById(env.DB, user.id))?.email_verified).toBe(true)
    expect((await credentialsOf(env.DB, user.id))[0].needs_email_check).toBe(true)
    expect((await findIdentity(env.DB, 'discord', 'd-1'))?.needs_email_check).toBe(true)
  })

  it('clearEmailCheck clears only the way that was proven', async () => {
    const user = await makeUser()
    await env.DB.prepare('UPDATE credentials SET needs_email_check = 1 WHERE user_id = ?').bind(user.id).run()
    await linkIdentity(env.DB, { provider: 'discord', provider_user_id: 'd-2', user_id: user.id, email: user.email, needs_email_check: true })
    await clearEmailCheck(env.DB, user.id, 'identity:discord:d-2')
    expect((await findIdentity(env.DB, 'discord', 'd-2'))?.needs_email_check).toBe(false)
    expect((await credentialsOf(env.DB, user.id))[0].needs_email_check).toBe(true)
    await clearEmailCheck(env.DB, user.id, 'credential:vnlf_id')
    expect((await credentialsOf(env.DB, user.id))[0].needs_email_check).toBe(false)
  })

  it('setPassword leaves one pbkdf2 credential', async () => {
    const user = await makeUser()
    await env.DB.prepare("INSERT INTO credentials (user_id, source, kind, hash) VALUES (?, 'vnlf', 'argon2id_legacy', '$argon2id$v=19$x')").bind(user.id).run()
    await setPassword(env.DB, user.id, 'mat-khau-moi-1')
    const creds = await credentialsOf(env.DB, user.id)
    expect(creds.map((c) => [c.source, c.kind])).toEqual([['vnlf_id', 'pbkdf2']])
    expect(creds[0].needs_email_check).toBe(false)
  })

  it('legacyUser maps an old id to the account', async () => {
    const user = await makeUser()
    await env.DB.prepare("INSERT INTO legacy_ids (source, legacy_id, user_id) VALUES ('apps', 'old-7', ?)").bind(user.id).run()
    expect((await legacyUser(env.DB, 'apps', 'old-7'))?.id).toBe(user.id)
    expect(await legacyUser(env.DB, 'vnlf', 'old-7')).toBeNull()
  })
})
