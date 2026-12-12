import { env } from 'cloudflare:test'
import { describe, expect, it } from 'vitest'
import { findByEmail, findIdentity, linkIdentity } from '../src/store/users'
import { Browser, makeUser } from './helpers'
import { outbound } from './outbound'

type Profile = { id: string; email?: string; verified?: boolean; name?: string }

function google(profile: Profile) {
  outbound.answer('https://accounts.google.com/.well-known/openid-configuration', () =>
    Response.json({
      authorization_endpoint: 'https://accounts.google.com/o/oauth2/v2/auth',
      token_endpoint: 'https://oauth2.googleapis.com/token',
      userinfo_endpoint: 'https://openidconnect.googleapis.com/v1/userinfo',
    }),
  )
  outbound.answer('https://oauth2.googleapis.com/token', async (req) => {
    const form = new URLSearchParams(await req.text())
    expect(form.get('client_secret')).toBe('g-secret')
    expect(form.get('code_verifier')).toMatch(/^[A-Za-z0-9_-]{43}$/)
    expect(form.get('redirect_uri')).toBe('https://id.test/callback/google')
    return Response.json({ access_token: 'g-access', token_type: 'Bearer' })
  })
  outbound.answer('https://openidconnect.googleapis.com/v1/userinfo', () =>
    Response.json({ sub: profile.id, email: profile.email, email_verified: profile.verified ?? true, name: profile.name ?? 'Google User' }),
  )
}

function discord(profile: Profile) {
  outbound.answer('https://discord.com/api/oauth2/token', () => Response.json({ access_token: 'd-access', token_type: 'Bearer' }))
  outbound.answer('https://discord.com/api/users/@me', () =>
    Response.json({ id: profile.id, username: 'discorduser', global_name: profile.name ?? null, email: profile.email ?? null, verified: profile.verified ?? false }),
  )
}

async function signInWith(b: Browser, provider: 'google' | 'discord', start = `/login/${provider}?return_to=%2Faccount`) {
  const go = await b.get(start)
  expect(go.status).toBe(302)
  const state = new URL(go.headers.get('location')!).searchParams.get('state')!
  return b.get(`/callback/${provider}?code=the-code&state=${state}`)
}

describe('Google and Discord', () => {
  it('google links to the password account with the same confirmed email', async () => {
    const user = await makeUser({ email: 'gmail-user@example.com', verified: true })
    google({ id: 'g-1', email: 'gmail-user@example.com' })
    const b = new Browser()
    const res = await signInWith(b, 'google')
    expect(res.status).toBe(302)
    expect(res.headers.get('location')).toBe('/account')
    expect((await findIdentity(env.DB, 'google', 'g-1'))?.user_id).toBe(user.id)
    expect((await b.get('/account')).status).toBe(200)
  })

  it('google with the email of an unconfirmed account signs in, links and confirms it (owner 12/12)', async () => {
    const user = await makeUser({ email: 'not-yet@example.com', password: 'mat-khau-cu-1' })
    // Whoever registered the address first may still be signed in: Google proving the mailbox ends that.
    const earlier = new Browser()
    expect((await earlier.post('/login', { identifier: user.email, password: 'mat-khau-cu-1' })).status).toBe(302)
    google({ id: 'g-2', email: 'not-yet@example.com' })
    const b = new Browser()
    const res = await signInWith(b, 'google')
    expect(res.status).toBe(302)
    expect(res.headers.get('location')).toBe('/account')
    expect((await b.get('/account')).status).toBe(200)
    expect((await findIdentity(env.DB, 'google', 'g-2'))?.user_id).toBe(user.id)
    expect((await findByEmail(env.DB, user.email))?.email_verified).toBe(true)
    expect((await earlier.get('/account')).status).toBe(302)
    expect(outbound.requests.some((r) => r.url.endsWith('/api/v1/auth/vnlf/backchannel-logout'))).toBe(true)
  })

  it('after that the old password still works, once the mailbox confirms it', async () => {
    const user = await makeUser({ email: 'not-yet-2@example.com', password: 'mat-khau-cu-1' })
    google({ id: 'g-12', email: user.email })
    expect((await signInWith(new Browser(), 'google')).status).toBe(302)
    const res = await new Browser().post('/login', { identifier: user.email, password: 'mat-khau-cu-1' })
    expect(res.status).toBe(200)
    expect(res.headers.getSetCookie().some((l) => l.startsWith('__Host-vnlf_id='))).toBe(false)
    expect(outbound.sent.map((m) => m.to)).toEqual([user.email])
  })

  it('discord with a verified email of an unconfirmed account signs in too', async () => {
    const user = await makeUser({ email: 'dc-new@example.com' })
    discord({ id: 'd-12', email: 'dc-new@example.com', verified: true })
    const res = await signInWith(new Browser(), 'discord')
    expect(res.status).toBe(302)
    expect((await findIdentity(env.DB, 'discord', 'd-12'))?.user_id).toBe(user.id)
  })

  it('discord with an unverified email makes no link and asks to sign in', async () => {
    await makeUser({ email: 'dc@example.com', verified: true })
    discord({ id: 'd-1', email: 'dc@example.com', verified: false })
    const res = await signInWith(new Browser(), 'discord')
    expect(res.status).toBe(409)
    expect(await findIdentity(env.DB, 'discord', 'd-1')).toBeNull()
  })

  it('a discord link the merge could not prove asks for the email check', async () => {
    const user = await makeUser({ verified: true })
    await linkIdentity(env.DB, { provider: 'discord', provider_user_id: 'd-2', user_id: user.id, email: user.email, needs_email_check: true })
    discord({ id: 'd-2', email: user.email, verified: true })
    const res = await signInWith(new Browser(), 'discord')
    expect(res.status).toBe(200)
    expect(res.headers.getSetCookie().some((l) => l.startsWith('__Host-vnlf_id='))).toBe(false)
    expect(outbound.sent.map((m) => m.to)).toEqual([user.email])
  })

  it('a new google user gets an account', async () => {
    google({ id: 'g-3', email: 'Brand-New@Example.com', name: 'Người Mới' })
    const res = await signInWith(new Browser(), 'google')
    expect(res.status).toBe(302)
    const user = await findByEmail(env.DB, 'brand-new@example.com')
    expect(user).toMatchObject({ display_name: 'Người Mới', email_verified: true })
    expect((await findIdentity(env.DB, 'google', 'g-3'))?.user_id).toBe(user!.id)
  })

  it('a wrong state is refused', async () => {
    google({ id: 'g-4', email: 'state@example.com' })
    const b = new Browser()
    await b.get('/login/google')
    const res = await b.get('/callback/google?code=the-code&state=not-the-state')
    expect(res.status).toBe(400)
    expect(await findIdentity(env.DB, 'google', 'g-4')).toBeNull()
  })

  it('linking from the account page adds discord to the signed-in, confirmed account', async () => {
    const user = await makeUser({ password: 'mat-khau-123', verified: true })
    const b = new Browser()
    await b.post('/login', { identifier: user.email, password: 'mat-khau-123' })
    discord({ id: 'd-3', email: 'other-address@example.com', verified: false })
    const res = await signInWith(b, 'discord', '/login/discord?link=1')
    expect(res.status).toBe(302)
    expect(res.headers.get('location')).toBe('/account')
    expect((await findIdentity(env.DB, 'discord', 'd-3'))?.user_id).toBe(user.id)
  })

  it('the last way to sign in cannot be unlinked', async () => {
    google({ id: 'g-5', email: 'only-google@example.com' })
    const b = new Browser()
    await signInWith(b, 'google')
    const res = await b.post('/account/unlink', { provider: 'google' })
    expect(res.status).toBe(400)
    expect(await findIdentity(env.DB, 'google', 'g-5')).not.toBeNull()
  })

  it('a second way can be unlinked', async () => {
    const user = await makeUser({ password: 'mat-khau-123', verified: true })
    google({ id: 'g-6', email: user.email })
    const b = new Browser()
    await signInWith(b, 'google')
    const res = await b.post('/account/unlink', { provider: 'google' })
    expect(res.status).toBe(302)
    expect(await findIdentity(env.DB, 'google', 'g-6')).toBeNull()
  })
})
