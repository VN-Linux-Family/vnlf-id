import { SELF, env } from 'cloudflare:test'
import { beforeEach, describe, expect, it } from 'vitest'
import { verifyJwt } from '../src/lib/keys'
import { credentialsOf } from '../src/store/users'
import { Browser, makeUser } from './helpers'
import { APP_CENTER, LOOPBACK, authorizePath, pkce, token } from './oidc-helpers'
import { outbound } from './outbound'

// The App Center asks for the password in its own window (owner, 2026-12-12) and trades it here for tokens,
// with the OAuth password grant. Only that client may; Google and Discord still go through the browser.
const SCOPE = 'openid email profile offline_access'
// Each test comes from its own address, like each Browser, so the address counter starts at zero.
let ip = ''
beforeEach(() => {
  ip = `10.9.${Math.floor(Math.random() * 250)}.${Math.floor(Math.random() * 250)}`
})
const password = (username: string, pw: string, extra: Record<string, string> = {}) =>
  SELF.fetch('https://id.test/token', {
    method: 'POST',
    headers: { 'content-type': 'application/x-www-form-urlencoded', 'CF-Connecting-IP': ip },
    body: new URLSearchParams({ grant_type: 'password', client_id: APP_CENTER, username, password: pw, scope: SCOPE, ...extra }),
  })

describe('App Center password sign-in', () => {
  it('gives App Center tokens and a refresh token that works', async () => {
    const user = await makeUser({ password: 'mat-khau-123', verified: true })
    const res = await password(user.email, 'mat-khau-123')
    expect(res.status).toBe(200)
    expect(res.headers.get('cache-control')).toBe('no-store')
    const body = (await res.json()) as Record<string, string>
    const access = await verifyJwt(env, body.access_token, APP_CENTER, 'at+jwt')
    expect(access?.sub).toBe(user.id)
    expect(body.scope).toBe(SCOPE)
    expect(body.refresh_token).toBeTruthy()
    const again = await token({ grant_type: 'refresh_token', client_id: APP_CENTER, refresh_token: body.refresh_token })
    expect(again.status).toBe(200)
  })

  it('takes the username as well as the email', async () => {
    const user = await makeUser({ password: 'mat-khau-123', username: 'lan_vnlf' })
    expect((await password('lan_vnlf', 'mat-khau-123')).status).toBe(200)
    expect((await password(user.email.toUpperCase(), 'mat-khau-123')).status).toBe(200)
  })

  it('a wrong password, an unknown account or a disabled one is invalid_grant', async () => {
    const user = await makeUser({ password: 'mat-khau-123' })
    for (const res of [await password(user.email, 'sai-roi'), await password('khong-co@example.com', 'mat-khau-123')]) {
      expect(res.status).toBe(400)
      expect(await res.json()).toEqual({ error: 'invalid_grant' })
    }
    await env.DB.prepare("UPDATE users SET status = 'disabled' WHERE id = ?").bind(user.id).run()
    expect((await password(user.email, 'mat-khau-123')).status).toBe(400)
  })

  it('no refresh token without offline_access, and openid is needed', async () => {
    const user = await makeUser({ password: 'mat-khau-123' })
    const body = (await (await password(user.email, 'mat-khau-123', { scope: 'openid email' })).json()) as Record<string, string>
    expect(body.refresh_token).toBeUndefined()
    const res = await password(user.email, 'mat-khau-123', { scope: 'email' })
    expect(res.status).toBe(400)
    expect(await res.json()).toMatchObject({ error: 'invalid_scope' })
  })

  it('only the App Center may use it', async () => {
    const user = await makeUser({ password: 'mat-khau-123' })
    const res = await token({ grant_type: 'password', username: user.email, password: 'mat-khau-123', scope: SCOPE }, `Basic ${btoa('apps-site:apps-secret')}`)
    expect(res.status).toBe(400)
    expect(await res.json()).toEqual({ error: 'unauthorized_client' })
  })

  it('shares the web form limit: the 11th try in 15 minutes is refused before the check', async () => {
    const user = await makeUser({ password: 'mat-khau-123' })
    for (let i = 0; i < 10; i++) expect((await password(user.email, `sai-${i}`)).status).toBe(400)
    const res = await password(user.email, 'mat-khau-123')
    expect(res.status).toBe(429)
    expect(await res.json()).toMatchObject({ error: 'too_many_attempts' })
    const web = await new Browser('10.8.0.1').post('/login', { identifier: user.email, password: 'mat-khau-123' })
    expect(web.status).toBe(429)
  })

  it('a right password takes back its own count, as on the web form', async () => {
    const user = await makeUser({ password: 'mat-khau-123' })
    for (let i = 0; i < 9; i++) await password(user.email, `sai-${i}`)
    for (let i = 0; i < 3; i++) expect((await password(user.email, 'mat-khau-123')).status).toBe(200)
    expect((await password(user.email, 'sai-lan-10')).status).toBe(400)
    expect((await password(user.email, 'mat-khau-123')).status).toBe(429)
  })

  it('an old VNLF password VNLF Social cannot check is temporarily_unavailable', async () => {
    const user = await makeUser()
    await env.DB.batch([
      env.DB.prepare('DELETE FROM credentials WHERE user_id = ?').bind(user.id),
      env.DB.prepare("INSERT INTO credentials (user_id, source, kind, hash) VALUES (?, 'vnlf', 'argon2id_legacy', '$argon2id$v=19$m=65536,t=2,p=1$x$y')").bind(user.id),
      env.DB.prepare("INSERT INTO legacy_ids (source, legacy_id, user_id) VALUES ('vnlf', ?, ?)").bind(crypto.randomUUID(), user.id),
    ])
    const res = await password(user.email, 'mat-khau-vnlf')
    expect(res.status).toBe(503)
    expect(await res.json()).toMatchObject({ error: 'temporarily_unavailable' })
  })

  it('an account that must confirm its email first is sent to the browser, nothing mailed', async () => {
    const user = await makeUser({ password: 'mat-khau-123' })
    await env.DB.prepare('UPDATE credentials SET needs_email_check = 1 WHERE user_id = ?').bind(user.id).run()
    const res = await password(user.email, 'mat-khau-123')
    expect(res.status).toBe(400)
    expect(await res.json()).toMatchObject({ error: 'interaction_required' })
    expect(outbound.sent).toHaveLength(0)
    expect((await credentialsOf(env.DB, user.id))[0].needs_email_check).toBe(true)
  })

  it('discovery lists the password grant', async () => {
    const d = (await (await SELF.fetch('https://id.test/.well-known/openid-configuration')).json()) as { grant_types_supported: string[] }
    expect(d.grant_types_supported).toContain('password')
  })
})

// VNLF Social's app (Flutter) keeps its own password box: the VNLF Social server sends the password on, with its
// client secret (owner, 2026-12-12). Every try then comes from that one server, so only the account's own counter
// applies here; VNLF Social limits each user's address itself.
const SOCIAL = `Basic ${btoa('vnlf-social:vnlf-secret')}`
const socialPassword = (username: string, pw: string, auth = SOCIAL) =>
  SELF.fetch('https://id.test/token', {
    method: 'POST',
    headers: { 'content-type': 'application/x-www-form-urlencoded', 'CF-Connecting-IP': '10.7.7.7', authorization: auth },
    body: new URLSearchParams({ grant_type: 'password', username, password: pw, scope: 'openid email profile' }),
  })

describe('VNLF Social password sign-in', () => {
  it('gives VNLF Social tokens with its legacy id', async () => {
    const user = await makeUser({ password: 'mat-khau-123' })
    await env.DB.prepare("INSERT INTO legacy_ids (user_id, source, legacy_id) VALUES (?, 'vnlf', 'vnlf-77')").bind(user.id).run()
    const res = await socialPassword(user.email, 'mat-khau-123')
    expect(res.status).toBe(200)
    const body = (await res.json()) as { id_token: string; refresh_token?: string }
    expect(body.refresh_token).toBeUndefined()
    const claims = await verifyJwt(env, body.id_token, 'vnlf-social')
    expect(claims).toMatchObject({ sub: user.id, aud: 'vnlf-social', legacy_id: 'vnlf-77', email: user.email })
  })

  it('needs its client secret', async () => {
    const user = await makeUser({ password: 'mat-khau-123' })
    const res = await socialPassword(user.email, 'mat-khau-123', `Basic ${btoa('vnlf-social:wrong')}`)
    expect(res.status).toBe(401)
  })

  it('wrong passwords for many accounts from the one server do not lock out the others', async () => {
    for (let i = 0; i < 11; i++) {
      const other = await makeUser({ password: 'mat-khau-123' })
      expect((await socialPassword(other.email, 'sai')).status).toBe(400)
    }
    const user = await makeUser({ password: 'mat-khau-123' })
    expect((await socialPassword(user.email, 'mat-khau-123')).status).toBe(200)
  })

  it('one account still stops at its 11th try', async () => {
    const user = await makeUser({ password: 'mat-khau-123' })
    for (let i = 0; i < 10; i++) expect((await socialPassword(user.email, `sai-${i}`)).status).toBe(400)
    expect((await socialPassword(user.email, 'mat-khau-123')).status).toBe(429)
  })
})

describe('provider hint on authorize', () => {
  it('signed out, provider=google goes straight to Google and back', async () => {
    const { challenge } = await pkce()
    const path = authorizePath({ client_id: APP_CENTER, redirect_uri: LOOPBACK, code_challenge: challenge, provider: 'google', ui_locales: 'en' })
    const res = await new Browser().get(path)
    expect(res.status).toBe(302)
    const next = new URL(res.headers.get('location')!, 'https://id.test')
    expect(next.pathname).toBe('/login/google')
    const back = new URLSearchParams(next.searchParams.get('return_to')!.split('?')[1])
    expect(back.get('provider')).toBeNull()
    expect(back.get('client_id')).toBe(APP_CENTER)
    expect(next.searchParams.get('lang')).toBe('en')
  })

  it('signed out, screen=register opens account creation and comes back to authorize', async () => {
    const { challenge } = await pkce()
    const res = await new Browser().get(authorizePath({ client_id: APP_CENTER, redirect_uri: LOOPBACK, code_challenge: challenge, screen: 'register', lang: 'vi' }))
    expect(res.status).toBe(302)
    const next = new URL(res.headers.get('location')!, 'https://id.test')
    expect(next.pathname).toBe('/register')
    expect(next.searchParams.get('lang')).toBe('vi')
    const back = next.searchParams.get('return_to')!
    expect(back.startsWith('/authorize?')).toBe(true)
    expect(new URLSearchParams(back.split('?')[1]).get('screen')).toBeNull()
  })

  it('an unknown provider is the usual sign-in page', async () => {
    const { challenge } = await pkce()
    const res = await new Browser().get(authorizePath({ client_id: APP_CENTER, redirect_uri: LOOPBACK, code_challenge: challenge, provider: 'myspace' }))
    expect(new URL(res.headers.get('location')!, 'https://id.test').pathname).toBe('/login')
  })
})
