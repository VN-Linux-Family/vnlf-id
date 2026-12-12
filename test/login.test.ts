import { describe, expect, it } from 'vitest'
import { Browser, makeUser } from './helpers'

describe('password sign-in', () => {
  it('a right password starts a session and goes to return_to', async () => {
    const user = await makeUser({ password: 'mat-khau-dung-1' })
    const b = new Browser()
    const res = await b.post('/login', { identifier: user.email, password: 'mat-khau-dung-1', return_to: '/authorize?client_id=apps-site' })
    expect(res.status).toBe(302)
    expect(res.headers.get('location')).toBe('/authorize?client_id=apps-site')
    const cookie = res.headers.getSetCookie().find((l) => l.startsWith('__Host-vnlf_id='))!
    expect(cookie).toMatch(/HttpOnly/)
    expect(cookie).toMatch(/Secure/)
    expect(cookie).toMatch(/SameSite=Lax/)
    expect(cookie).toMatch(/Path=\//)
    const account = await b.get('/account')
    expect(account.status).toBe(200)
    expect(await account.text()).toContain(user.email)
  })

  it('a wrong password says the same thing as an unknown account', async () => {
    const user = await makeUser({ password: 'mat-khau-dung-1' })
    const b = new Browser()
    const wrong = await b.post('/login', { identifier: user.email, password: 'sai-roi-123' })
    const unknown = await b.post('/login', { identifier: 'nobody-here@example.com', password: 'sai-roi-123' })
    expect(wrong.status).toBe(unknown.status)
    expect((await wrong.text()).replaceAll(user.email, '')).toBe((await unknown.text()).replaceAll('nobody-here@example.com', ''))
  })

  it('return_to to another site is ignored', async () => {
    const user = await makeUser({ password: 'mat-khau-dung-1' })
    for (const evil of ['https://evil.example/', '//evil.example/x', '/\\evil.example']) {
      const res = await new Browser().post('/login', { identifier: user.email, password: 'mat-khau-dung-1', return_to: evil })
      expect(res.status).toBe(302)
      expect(res.headers.get('location')).toBe('/account')
    }
  })

  it('a form without the CSRF token is refused', async () => {
    const user = await makeUser({ password: 'mat-khau-dung-1' })
    const b = new Browser()
    await b.get('/login')
    const res = await b.post('/login', { identifier: user.email, password: 'mat-khau-dung-1' }, { csrf: false })
    expect(res.status).toBe(403)
    expect(res.headers.getSetCookie().some((l) => l.startsWith('__Host-vnlf_id='))).toBe(false)
  })

  it('the 11th failed sign-in in 15 minutes is refused', async () => {
    const user = await makeUser({ password: 'mat-khau-dung-1' })
    for (let i = 0; i < 10; i++) {
      const res = await new Browser().post('/login', { identifier: user.email, password: `sai-${i}-abc` })
      expect(res.status).toBe(401)
    }
    const res = await new Browser().post('/login', { identifier: user.email, password: 'mat-khau-dung-1' })
    expect(res.status).toBe(429)
    expect(await res.text()).toContain('15 phút')
  })

  it('ten failures from one address stop that address', async () => {
    const b = new Browser()
    for (let i = 0; i < 10; i++) await b.post('/login', { identifier: `ghost${i}@example.com`, password: 'sai-roi-123' })
    const user = await makeUser({ password: 'mat-khau-dung-1' })
    const res = await b.post('/login', { identifier: user.email, password: 'mat-khau-dung-1' })
    expect(res.status).toBe(429)
  })

  it('pages carry the CSP and refuse framing', async () => {
    const res = await new Browser().get('/login')
    expect(res.headers.get('content-security-policy')).toContain("frame-ancestors 'none'")
    expect(res.headers.get('content-security-policy')).toContain("default-src 'self'")
    expect(res.headers.get('x-frame-options')).toBe('DENY')
    expect(res.headers.get('referrer-policy')).toBe('no-referrer')
  })

  it('the sign-in page speaks English when asked', async () => {
    const res = await new Browser().get('/login?ui_locales=en')
    expect(await res.text()).toContain('Sign in')
    const vi = await new Browser().get('/login')
    expect(await vi.text()).toContain('Đăng nhập')
  })

  it('signing out ends the session', async () => {
    const user = await makeUser({ password: 'mat-khau-dung-1' })
    const b = new Browser()
    await b.post('/login', { identifier: user.email, password: 'mat-khau-dung-1' })
    const out = await b.get('/logout')
    expect(out.status).toBe(200)
    const account = await b.get('/account')
    expect(account.status).toBe(302)
    expect(account.headers.get('location')).toBe('/login?return_to=%2Faccount')
  })
  it('Vietnamese by default, even for an English browser; the footer switch remembers English', async () => {
    const b = new Browser()
    expect(await (await b.get('/login', { 'accept-language': 'en-US,en;q=0.9' })).text()).toContain('Đăng nhập')
    const switched = await b.get('/login?lang=en')
    expect(await switched.text()).toContain('Sign in')
    expect(await (await b.get('/login')).text()).toContain('Sign in')
    const back = await (await b.get('/login?lang=vi')).text()
    expect(back).toContain('Đăng nhập')
    expect(back).toContain('>English</a>')
  })
})
