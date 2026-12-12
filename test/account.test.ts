import { env } from 'cloudflare:test'
import { describe, expect, it } from 'vitest'
import { findById } from '../src/store/users'
import { Browser, makeUser } from './helpers'

async function signedIn(password = 'mat-khau-123') {
  const user = await makeUser({ password, verified: true })
  const b = new Browser()
  await b.post('/login', { identifier: user.email, password })
  return { user, b }
}

const count = async (table: string, userId: string) =>
  (await env.DB.prepare(`SELECT COUNT(*) AS n FROM ${table} WHERE user_id = ?`).bind(userId).first<{ n: number }>())!.n

describe('editing the account', () => {
  it('the display name can be changed, within the same rules as registration', async () => {
    const { user, b } = await signedIn()
    const res = await b.post('/account/name', { display_name: '  Lan Phương  ' })
    expect(res.status).toBe(302)
    expect(res.headers.get('location')).toBe('/account')
    expect((await findById(env.DB, user.id))!.display_name).toBe('Lan Phương')
    expect((await b.post('/account/name', { display_name: '   ' })).status).toBe(400)
    expect((await b.post('/account/name', { display_name: 'x'.repeat(65) })).status).toBe(400)
    expect((await findById(env.DB, user.id))!.display_name).toBe('Lan Phương')
  })

  it('a password change needs the current password and signs out the other browsers', async () => {
    const { user, b } = await signedIn('mat-khau-cu-1')
    const other = new Browser()
    await other.post('/login', { identifier: user.email, password: 'mat-khau-cu-1' })
    expect((await other.get('/account')).status).toBe(200)
    const wrong = await b.post('/account/password', { current: 'khong-phai-123', password: 'mat-khau-moi-1' })
    expect(wrong.status).toBe(400)
    const short = await b.post('/account/password', { current: 'mat-khau-cu-1', password: 'ngan' })
    expect(short.status).toBe(400)
    const ok = await b.post('/account/password', { current: 'mat-khau-cu-1', password: 'mat-khau-moi-1' })
    expect(ok.status).toBe(200)
    expect((await b.get('/account')).status).toBe(200)
    expect((await other.get('/account')).status).toBe(302)
    expect((await new Browser().post('/login', { identifier: user.email, password: 'mat-khau-cu-1' })).status).toBe(401)
    expect((await new Browser().post('/login', { identifier: user.email, password: 'mat-khau-moi-1' })).status).toBe(302)
  })

  it('guessing the current password stops after ten tries', async () => {
    const { b } = await signedIn('mat-khau-dung-9')
    for (let i = 0; i < 10; i++) await b.post('/account/password', { current: `sai-${i}-12345`, password: 'mat-khau-moi-9' })
    const res = await b.post('/account/password', { current: 'mat-khau-dung-9', password: 'mat-khau-moi-9' })
    expect(res.status).toBe(429)
  })

  it('an account without a password gets the reset link, not a password form', async () => {
    const { user, b } = await signedIn()
    await env.DB.prepare('DELETE FROM credentials WHERE user_id = ?').bind(user.id).run()
    const page = await (await b.get('/account')).text()
    expect(page).not.toContain('action="/account/password"')
    expect(page).toContain('href="/forgot')
    expect((await b.post('/account/password', { current: '', password: 'mat-khau-moi-1' })).status).toBe(400)
  })

  it('deleting the account needs the email typed and the password, then nothing of it is left', async () => {
    const { user, b } = await signedIn('mat-khau-xoa-1')
    expect((await b.post('/account/delete', { email: user.email, password: 'mat-khau-xoa-1' }, { csrf: false })).status).toBe(403)
    expect((await b.post('/account/delete', { email: 'khac@example.com', password: 'mat-khau-xoa-1' })).status).toBe(400)
    expect((await b.post('/account/delete', { email: user.email, password: 'sai-mat-khau-1' })).status).toBe(400)
    expect(await findById(env.DB, user.id)).not.toBeNull()
    const res = await b.post('/account/delete', { email: user.email.toUpperCase(), password: 'mat-khau-xoa-1' })
    expect(res.status).toBe(200)
    expect(await findById(env.DB, user.id)).toBeNull()
    for (const table of ['credentials', 'sessions', 'legacy_ids', 'email_tokens']) expect(await count(table, user.id)).toBe(0)
    expect((await b.get('/account')).status).toBe(302)
    expect((await new Browser().post('/login', { identifier: user.email, password: 'mat-khau-xoa-1' })).status).toBe(401)
  })

  it('an account without a password is deleted with the email typed', async () => {
    const { user, b } = await signedIn()
    await env.DB.prepare('DELETE FROM credentials WHERE user_id = ?').bind(user.id).run()
    expect((await b.post('/account/delete', { email: user.email })).status).toBe(200)
    expect(await findById(env.DB, user.id)).toBeNull()
  })
})

describe('sign-in names the app', () => {
  const at = (client: string) => `/login?return_to=${encodeURIComponent(`/authorize?response_type=code&client_id=${client}`)}`

  it('says which app the person is signing in to', async () => {
    const b = new Browser()
    expect(await (await b.get(at('apps-site'))).text()).toContain('Đăng nhập để tiếp tục vào trang ứng dụng VNLF.')
    expect(await (await b.get(at('caramos-app-center'))).text()).toContain('Đăng nhập để tiếp tục vào App Center trên CaramOS.')
    expect(await (await b.get(`${at('apps-site')}&lang=en`)).text()).toContain('Sign in to continue to the VNLF apps site.')
    const reg = `/register?return_to=${encodeURIComponent('/authorize?client_id=apps-site')}`
    expect(await (await new Browser().get(reg)).text()).toContain('Tạo tài khoản để dùng trang ứng dụng VNLF.')
  })

  it('keeps the plain wording without a known app', async () => {
    const b = new Browser()
    for (const path of ['/login', at('no-such-client'), `/login?return_to=${encodeURIComponent('/account')}`]) {
      const text = await (await b.get(path)).text()
      expect(text).toContain('Dùng tài khoản VNLF hoặc tài khoản trang ứng dụng bạn đã có.')
      expect(text).not.toContain('Đăng nhập để tiếp tục vào')
    }
  })
})
