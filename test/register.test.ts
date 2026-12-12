import { env } from 'cloudflare:test'
import { describe, expect, it } from 'vitest'
import { findByEmail } from '../src/store/users'
import { Browser, makeUser } from './helpers'
import { outbound } from './outbound'

function pathOf(link: string) {
  const u = new URL(link)
  return u.pathname + u.search
}

describe('register and confirm the email', () => {
  it('register signs in with email_verified false and sends one link', async () => {
    const b = new Browser()
    const res = await b.post('/register', { email: ' Hoa@Example.com ', display_name: 'Hoa', password: 'mat-khau-cua-hoa' })
    expect(res.status).toBe(302)
    expect(res.headers.get('location')).toBe('/account')
    expect((await findByEmail(env.DB, 'hoa@example.com'))?.email_verified).toBe(false)
    expect(outbound.sent).toHaveLength(1)
    expect(outbound.sent[0]).toMatchObject({ to: 'hoa@example.com', from: 'VNLF <noreply@vietnamlinuxfamily.net>' })
    expect((await b.get('/account')).status).toBe(200)
  })

  it('a short password or one equal to the email is refused', async () => {
    const b = new Browser()
    expect((await b.post('/register', { email: 'ngan@example.com', display_name: 'N', password: 'ngan' })).status).toBe(400)
    expect((await b.post('/register', { email: 'ngan@example.com', display_name: 'N', password: 'NGAN@example.com' })).status).toBe(400)
    expect(await findByEmail(env.DB, 'ngan@example.com')).toBeNull()
  })

  it('the link confirms the email once', async () => {
    const b = new Browser()
    await b.post('/register', { email: 'minh@example.com', display_name: 'Minh', password: 'mat-khau-cua-minh' })
    const link = outbound.lastLink('minh@example.com')
    expect((await b.get(pathOf(link))).status).toBe(200)
    expect((await findByEmail(env.DB, 'minh@example.com'))?.email_verified).toBe(false)
    const token = new URL(link).searchParams.get('token')!
    expect((await b.post('/verify', { token })).status).toBe(200)
    expect((await findByEmail(env.DB, 'minh@example.com'))?.email_verified).toBe(true)
    const again = await b.post('/verify', { token })
    expect(again.status).toBe(400)
    expect(await again.text()).toContain('đã dùng')
  })

  it('six registrations from one address in an hour: the sixth is refused', async () => {
    const b = new Browser()
    for (let i = 0; i < 5; i++) {
      const res = await b.post('/register', { email: `many${i}@example.com`, display_name: 'M', password: 'mat-khau-123' })
      expect(res.status).toBe(302)
    }
    const res = await b.post('/register', { email: 'many5@example.com', display_name: 'M', password: 'mat-khau-123' })
    expect(res.status).toBe(429)
  })
})

describe('forgot and reset', () => {
  it('forgot answers the same for a known and an unknown email', async () => {
    const user = await makeUser({ email: 'quen@example.com' })
    const b = new Browser()
    const known = await b.post('/forgot', { identifier: user.email })
    const unknown = await b.post('/forgot', { identifier: 'khong-co@example.com' })
    expect(known.status).toBe(unknown.status)
    expect((await known.text()).replaceAll(user.email, '')).toBe((await unknown.text()).replaceAll('khong-co@example.com', ''))
    expect(outbound.sent.map((m) => m.to)).toEqual([user.email])
  })

  it('a second email within 5 minutes is not sent', async () => {
    const user = await makeUser()
    const b = new Browser()
    await b.post('/forgot', { identifier: user.email })
    await b.post('/forgot', { identifier: user.email })
    expect(outbound.sent).toHaveLength(1)
  })

  it('reset sets the password, confirms the email, and signs in', async () => {
    const user = await makeUser({ password: 'mat-khau-cu-123' })
    const b = new Browser()
    await b.post('/forgot', { identifier: user.email })
    const link = outbound.lastLink(user.email)
    expect((await b.get(pathOf(link))).status).toBe(200)
    const res = await b.post('/reset', { token: new URL(link).searchParams.get('token')!, password: 'mat-khau-moi-456' })
    expect(res.status).toBe(302)
    expect(res.headers.get('location')).toBe('/account')
    expect((await findByEmail(env.DB, user.email))?.email_verified).toBe(true)
    expect((await new Browser().post('/login', { identifier: user.email, password: 'mat-khau-moi-456' })).status).toBe(302)
    expect((await new Browser().post('/login', { identifier: user.email, password: 'mat-khau-cu-123' })).status).toBe(401)
  })

  it('an expired reset link is refused', async () => {
    const user = await makeUser({ password: 'mat-khau-cu-123' })
    const b = new Browser()
    await b.post('/forgot', { identifier: user.email })
    const token = new URL(outbound.lastLink(user.email)).searchParams.get('token')!
    await env.DB.prepare('UPDATE email_tokens SET expires_at = ? WHERE user_id = ?').bind(Math.floor(Date.now() / 1000) - 60, user.id).run()
    const res = await b.post('/reset', { token, password: 'mat-khau-moi-456' })
    expect(res.status).toBe(400)
    expect(await res.text()).toContain('hết hạn')
  })
})

describe('merged accounts', () => {
  it('a VNLF password on a merged account asks to confirm the email first, then signs in', async () => {
    const user = await makeUser({ password: 'mat-khau-vnlf-1' })
    await env.DB.prepare('UPDATE credentials SET needs_email_check = 1 WHERE user_id = ?').bind(user.id).run()
    const b = new Browser()
    const first = await b.post('/login', { identifier: user.email, password: 'mat-khau-vnlf-1', return_to: '/authorize?client_id=apps-site' })
    expect(first.status).toBe(200)
    expect(first.headers.getSetCookie().some((l) => l.startsWith('__Host-vnlf_id='))).toBe(false)
    expect(outbound.sent.map((m) => m.to)).toEqual([user.email])

    const link = outbound.lastLink(user.email)
    expect((await b.get(pathOf(link))).status).toBe(200)
    const confirmed = await b.post('/confirm-email', { token: new URL(link).searchParams.get('token')! })
    expect(confirmed.status).toBe(200)
    expect(await confirmed.text()).toContain('/login?return_to=%2Fauthorize%3Fclient_id%3Dapps-site')

    const again = await b.post('/login', { identifier: user.email, password: 'mat-khau-vnlf-1', return_to: '/authorize?client_id=apps-site' })
    expect(again.status).toBe(302)
    expect(again.headers.get('location')).toBe('/authorize?client_id=apps-site')
  })
  it('a confirm link opened in another browser proves nothing', async () => {
    const user = await makeUser({ password: 'mat-khau-vnlf-1' })
    await env.DB.prepare('UPDATE credentials SET needs_email_check = 1 WHERE user_id = ?').bind(user.id).run()
    await new Browser().post('/login', { identifier: user.email, password: 'mat-khau-vnlf-1' })
    const token = new URL(outbound.lastLink(user.email)).searchParams.get('token')!
    const other = new Browser()
    const res = await other.post('/confirm-email', { token })
    expect(res.status).toBe(400)
    expect(await res.text()).toContain('đúng trình duyệt')
    expect((await new Browser().post('/login', { identifier: user.email, password: 'mat-khau-vnlf-1' })).status).toBe(200)
  })
})

describe('account page', () => {
  it('an unconfirmed account can ask for a new confirmation link, once per 5 minutes', async () => {
    const user = await makeUser({ password: 'mat-khau-123' })
    const b = new Browser()
    await b.post('/login', { identifier: user.email, password: 'mat-khau-123' })
    expect(await (await b.get('/account')).text()).toContain('Gửi lại liên kết xác nhận')
    const res = await b.post('/account/resend-verify', {})
    expect(res.status).toBe(200)
    expect(await res.text()).toContain('Đã gửi')
    expect(outbound.sent.map((m) => m.to)).toEqual([user.email])
    await b.post('/account/resend-verify', {})
    expect(outbound.sent).toHaveLength(1)
  })
})
