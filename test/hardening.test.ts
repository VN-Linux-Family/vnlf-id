import { env } from 'cloudflare:test'
import { describe, expect, it } from 'vitest'
import { base64url, sha256Hex } from '../src/lib/crypto'
import { issueEmailToken } from '../src/store/emailTokens'
import { issueRefresh, rotateRefresh } from '../src/store/refresh'
import { findById, findIdentity, linkIdentity } from '../src/store/users'
import { Browser, makeUser } from './helpers'
import { outbound } from './outbound'

const APP = 'caramos-app-center'

function googleAnswers(id: string, email: string) {
  outbound.answer('https://accounts.google.com/.well-known/openid-configuration', () =>
    Response.json({
      authorization_endpoint: 'https://accounts.google.com/o/oauth2/v2/auth',
      token_endpoint: 'https://oauth2.googleapis.com/token',
      userinfo_endpoint: 'https://openidconnect.googleapis.com/v1/userinfo',
    }),
  )
  outbound.answer('https://oauth2.googleapis.com/token', () => Response.json({ access_token: 'g-access', token_type: 'Bearer' }))
  outbound.answer('https://openidconnect.googleapis.com/v1/userinfo', () => Response.json({ sub: id, email, email_verified: true, name: 'G' }))
}

async function signedIn(over: { verified?: boolean } = {}) {
  const user = await makeUser({ password: 'mat-khau-123', verified: over.verified })
  const b = new Browser()
  expect((await b.post('/login', { identifier: user.email, password: 'mat-khau-123' })).status).toBe(302)
  return { user, b }
}

async function refreshFor(userId: string) {
  return issueRefresh(env.DB, { client_id: APP, user_id: userId, scope: 'openid offline_access', auth_time: Math.floor(Date.now() / 1000) })
}

async function resetPassword(userId: string) {
  const token = await issueEmailToken(env.DB, userId, 'reset')
  const res = await new Browser().post('/reset', { token, password: 'mat-khau-moi-456' })
  expect(res.status).toBe(302)
}

describe('takeover hardening', () => {
  it('google or discord cannot be linked while the email is not confirmed', async () => {
    const { b } = await signedIn()
    const res = await b.get('/login/discord?link=1')
    expect(res.status).toBe(403)
    expect(await res.text()).toContain('Xác nhận email')
    expect([...b.cookies.keys()].some((k) => k.endsWith('vnlf_up'))).toBe(false)
  })

  it('a link cookie made for this very session still fails while the email is not confirmed', async () => {
    const { user, b } = await signedIn()
    const saved = { p: 'google', s: 'state-1', v: 'v'.repeat(43), r: '/account', l: 'vi', link: await sha256Hex(b.session()!) }
    const cookie = base64url(new TextEncoder().encode(JSON.stringify(saved)))
    b.cookies.set('vnlf_up', cookie)
    b.cookies.set('__Host-vnlf_up', cookie)
    googleAnswers('g-unconfirmed', 'someone@example.com')
    expect((await b.get('/callback/google?code=c&state=state-1')).status).toBe(403)
    expect(await findIdentity(env.DB, 'google', 'g-unconfirmed')).toBeNull()
    expect((await findById(env.DB, user.id))?.email_verified).toBe(false)
  })

  it('the confirmation link only works for someone signed in to that account', async () => {
    const owner = new Browser()
    await owner.post('/register', { email: 'squat@example.com', display_name: 'S', password: 'mat-khau-cua-s' })
    const link = new URL(outbound.lastLink('squat@example.com'))
    const token = link.searchParams.get('token')!
    const stranger = new Browser()
    const look = await stranger.get(link.pathname + link.search)
    expect(look.status).toBe(302)
    expect(look.headers.get('location')).toMatch(/^\/login\?return_to=%2Fverify%3Ftoken%3D/)
    const press = await stranger.post('/verify', { token })
    expect(press.status).toBe(302)
    const user = await env.DB.prepare("SELECT id, email_verified FROM users WHERE email = 'squat@example.com'").first<{ id: string; email_verified: number }>()
    expect(user?.email_verified).toBe(0)
    expect((await owner.post('/verify', { token })).status).toBe(200)
    expect((await findById(env.DB, user!.id))?.email_verified).toBe(true)
  })

  it('a reset of an unconfirmed account drops its google and discord links', async () => {
    const user = await makeUser()
    await linkIdentity(env.DB, { provider: 'discord', provider_user_id: 'd-squatter', user_id: user.id, email: null })
    await resetPassword(user.id)
    expect(await findIdentity(env.DB, 'discord', 'd-squatter')).toBeNull()
  })

  it('a reset of a confirmed account keeps its links', async () => {
    const user = await makeUser({ verified: true })
    await linkIdentity(env.DB, { provider: 'discord', provider_user_id: 'd-owner', user_id: user.id, email: null })
    await resetPassword(user.id)
    expect((await findIdentity(env.DB, 'discord', 'd-owner'))?.user_id).toBe(user.id)
  })

  it('a password reset revokes refresh tokens', async () => {
    const user = await makeUser({ verified: true })
    const refresh = await refreshFor(user.id)
    await resetPassword(user.id)
    expect(await rotateRefresh(env.DB, refresh, APP)).toBe('invalid')
  })

  it('sign out everywhere ends every session and refresh token', async () => {
    const { user, b } = await signedIn({ verified: true })
    const other = new Browser()
    await other.post('/login', { identifier: user.email, password: 'mat-khau-123' })
    const refresh = await refreshFor(user.id)
    expect(await (await b.get('/account')).text()).toContain('Đăng xuất mọi nơi')
    expect((await b.post('/account/signout-all', {}, { csrf: false })).status).toBe(403)
    expect((await other.get('/account')).status).toBe(200)
    expect((await b.post('/account/signout-all', {})).status).toBe(200)
    expect((await other.get('/account')).status).toBe(302)
    expect((await b.get('/account')).status).toBe(302)
    expect(await rotateRefresh(env.DB, refresh, APP)).toBe('invalid')
  })
})

describe('limits hold under parallel requests', () => {
  it('25 wrong passwords at once: 10 are checked, the rest refused', async () => {
    const user = await makeUser({ password: 'mat-khau-123' })
    const b = new Browser()
    await b.get('/login')
    const results = await Promise.all(Array.from({ length: 25 }, () => b.post('/login', { identifier: user.email, password: 'sai-mat-khau' })))
    const codes = results.map((r) => r.status)
    expect(codes.filter((s) => s === 401)).toHaveLength(10)
    expect(codes.filter((s) => s === 429)).toHaveLength(15)
  })

  it('a right password does not count toward the limit', async () => {
    const user = await makeUser({ password: 'mat-khau-123' })
    const b = new Browser()
    for (let i = 0; i < 9; i++) await b.post('/login', { identifier: user.email, password: 'sai-mat-khau' })
    expect((await b.post('/login', { identifier: user.email, password: 'mat-khau-123' })).status).toBe(302)
    expect((await b.post('/login', { identifier: user.email, password: 'sai-mat-khau' })).status).toBe(401)
    expect((await b.post('/login', { identifier: user.email, password: 'sai-mat-khau' })).status).toBe(429)
  })

  it('five resend requests at once send one email', async () => {
    const { b } = await signedIn()
    await Promise.all(Array.from({ length: 5 }, () => b.post('/account/resend-verify', {})))
    expect(outbound.sent).toHaveLength(1)
  })
})

describe('cookies cannot be planted from other subdomains', () => {
  it('every cookie is host-only: __Host- name, Secure, Path=/, no Domain', async () => {
    const lines: string[] = []
    const keep = (r: Response) => lines.push(...r.headers.getSetCookie())
    const user = await makeUser({ password: 'mat-khau-123', verified: true })
    const b = new Browser()
    keep(await b.get('/login?lang=en'))
    keep(await b.post('/login', { identifier: user.email, password: 'mat-khau-123' }))
    googleAnswers('g-cookie', 'cookie@example.com')
    keep(await b.get('/login/google'))
    await linkIdentity(env.DB, { provider: 'discord', provider_user_id: 'd-cookie', user_id: user.id, email: null, needs_email_check: true })
    outbound.answer('https://discord.com/api/oauth2/token', () => Response.json({ access_token: 'd', token_type: 'Bearer' }))
    outbound.answer('https://discord.com/api/users/@me', () => Response.json({ id: 'd-cookie', username: 'x', email: null, verified: false }))
    const c = new Browser()
    const go = await c.get('/login/discord')
    keep(go)
    keep(await c.get(`/callback/discord?code=x&state=${new URL(go.headers.get('location')!).searchParams.get('state')}`))
    const names = new Set(lines.map((l) => l.split('=')[0]))
    for (const name of ['vnlf_csrf', 'vnlf_id', 'vnlf_up', 'vnlf_lang', 'vnlf_pending']) expect(names).toContain(`__Host-${name}`)
    for (const line of lines) {
      expect(line).toMatch(/^__Host-/)
      expect(line).toMatch(/;\s*Secure/i)
      expect(line).toMatch(/;\s*Path=\/(;|$)/i)
      expect(line).not.toMatch(/;\s*Domain=/i)
    }
  })

  it('a planted link cookie naming the victim does not link the attacker google', async () => {
    const { user, b } = await signedIn({ verified: true })
    const forged = { p: 'google', s: 'evil-state', v: 'e'.repeat(43), r: '/account', l: 'vi', link: user.id }
    const cookie = base64url(new TextEncoder().encode(JSON.stringify(forged)))
    b.cookies.set('vnlf_up', cookie)
    b.cookies.set('__Host-vnlf_up', cookie)
    googleAnswers('g-attacker', 'attacker@example.com')
    expect((await b.get('/callback/google?code=evil&state=evil-state')).status).toBe(400)
    expect(await findIdentity(env.DB, 'google', 'g-attacker')).toBeNull()
  })
})
