import { env } from 'cloudflare:test'
import { describe, expect, it } from 'vitest'
import { credentialsOf } from '../src/store/users'
import { Browser, makeUser } from './helpers'
import { outbound } from './outbound'

const VERIFY = 'https://vnlf.test/api/internal/vnlf-id/verify-password'

// An account imported from VNLF Social only: its argon2id hash, and its VNLF user id.
async function vnlfUser(opts: { needsCheck?: boolean } = {}) {
  const user = await makeUser()
  const legacyId = crypto.randomUUID()
  await env.DB.batch([
    env.DB.prepare('DELETE FROM credentials WHERE user_id = ?').bind(user.id),
    env.DB.prepare("INSERT INTO credentials (user_id, source, kind, hash, needs_email_check) VALUES (?, 'vnlf', 'argon2id_legacy', '$argon2id$v=19$m=65536,t=2,p=1$x$y', ?)").bind(user.id, opts.needsCheck ? 1 : 0),
    env.DB.prepare("INSERT INTO legacy_ids (source, legacy_id, user_id) VALUES ('vnlf', ?, ?)").bind(legacyId, user.id),
  ])
  return { ...user, legacyId }
}

function vnlfAnswers(legacyId: string, password: string) {
  outbound.answer(VERIFY, async (req) => {
    expect(req.method).toBe('POST')
    expect(req.headers.get('authorization')).toBe('Bearer legacy-secret')
    const body = (await req.json()) as { legacy_id: string; password: string }
    return Response.json({ ok: body.legacy_id === legacyId && body.password === password })
  })
}

describe('VNLF Social passwords', () => {
  it('a right VNLF password moves to pbkdf2 and signs in', async () => {
    const user = await vnlfUser()
    vnlfAnswers(user.legacyId, 'mat-khau-vnlf')
    const res = await new Browser().post('/login', { identifier: user.email, password: 'mat-khau-vnlf' })
    expect(res.status).toBe(302)
    const creds = await credentialsOf(env.DB, user.id)
    expect(creds.map((c) => [c.source, c.kind])).toEqual([['vnlf', 'pbkdf2']])

    outbound.requests.length = 0
    expect((await new Browser().post('/login', { identifier: user.email, password: 'mat-khau-vnlf' })).status).toBe(302)
    expect(outbound.requests.filter((r) => r.url === VERIFY)).toHaveLength(0)
  })

  it('a wrong VNLF password is a wrong password', async () => {
    const user = await vnlfUser()
    vnlfAnswers(user.legacyId, 'mat-khau-vnlf')
    const res = await new Browser().post('/login', { identifier: user.email, password: 'khong-phai' })
    expect(res.status).toBe(401)
    expect((await credentialsOf(env.DB, user.id))[0].kind).toBe('argon2id_legacy')
  })

  it('VNLF Social down: the page offers the reset email, Google and Discord', async () => {
    const user = await vnlfUser()
    outbound.answer(VERIFY, () => new Response('down', { status: 503 }))
    const res = await new Browser().post('/login', { identifier: user.email, password: 'mat-khau-vnlf' })
    expect(res.status).toBe(503)
    const body = await res.text()
    expect(body).toContain('chưa kết nối được VNLF')
    expect(body).toContain('href="/forgot')
  })

  it('a moved password keeps the email check of a merged account', async () => {
    const user = await vnlfUser({ needsCheck: true })
    vnlfAnswers(user.legacyId, 'mat-khau-vnlf')
    const res = await new Browser().post('/login', { identifier: user.email, password: 'mat-khau-vnlf' })
    expect(res.status).toBe(200)
    expect(res.headers.getSetCookie().some((l) => l.startsWith('__Host-vnlf_id='))).toBe(false)
    const [cred] = await credentialsOf(env.DB, user.id)
    expect([cred.kind, cred.needs_email_check]).toEqual(['pbkdf2', true])
  })

  it('an apps password still works on a merged account', async () => {
    const user = await vnlfUser()
    await env.DB.prepare("INSERT INTO credentials (user_id, source, kind, hash, salt) SELECT user_id, 'apps', 'pbkdf2', '68f1e4f67d498741d2f76f6c94acc3c2c48e5bc119227fd4570fea51b141b798', '00112233445566778899aabbccddeeff' FROM credentials WHERE user_id = ?").bind(user.id).run()
    const res = await new Browser().post('/login', { identifier: user.email, password: 'mật khẩu 1' })
    expect(res.status).toBe(302)
    expect(outbound.requests.filter((r) => r.url === VERIFY)).toHaveLength(0)
  })
})
