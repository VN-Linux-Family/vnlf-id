import { env } from 'cloudflare:test'
import { describe, expect, it } from 'vitest'
import { verifyJwt } from '../src/lib/keys'
import { Browser, makeUser } from './helpers'
import { outbound } from './outbound'

// OpenID Connect Back-Channel Logout 1.0: when a password changes, the account is deleted or the person signs out
// everywhere, VNLF ID tells VNLF Social, which ends its own sessions of that account.
const BACKCHANNEL = 'https://vietnamlinuxfamily.net/api/v1/auth/vnlf/backchannel-logout'
const EVENT = 'http://schemas.openid.net/event/backchannel-logout'

async function signedIn(password = 'mat-khau-123') {
  const user = await makeUser({ password, verified: true })
  const b = new Browser()
  await b.post('/login', { identifier: user.email, password })
  return { user, b }
}

// The body is read inside the handler: a Worker's request body cannot be read from the test once it has ended.
type Got = { method: string; type: string; body: string }
function listen(status = 200) {
  const got: Got[] = []
  outbound.answer(BACKCHANNEL, async (req) => {
    got.push({ method: req.method, type: req.headers.get('content-type') ?? '', body: await req.text() })
    return new Response(null, { status })
  })
  return got
}

async function tokenOf(req: Got) {
  expect(req.method).toBe('POST')
  expect(req.type).toContain('application/x-www-form-urlencoded')
  const token = new URLSearchParams(req.body).get('logout_token')!
  const claims = await verifyJwt(env, token, 'vnlf-social', 'logout+jwt')
  expect(claims).not.toBeNull()
  return claims!
}

describe('back-channel logout to VNLF Social', () => {
  it('a password change sends a logout token for the account', async () => {
    const got = listen()
    const { user, b } = await signedIn('mat-khau-cu-1')
    expect((await b.post('/account/password', { current: 'mat-khau-cu-1', password: 'mat-khau-moi-1' })).status).toBe(200)
    expect(got).toHaveLength(1)
    const claims = await tokenOf(got[0])
    expect(claims).toMatchObject({ sub: user.id, aud: 'vnlf-social', reason: 'password', events: { [EVENT]: {} } })
    expect(typeof claims.jti).toBe('string')
    expect(claims.nonce).toBeUndefined()
    expect(claims.exp! - claims.iat!).toBe(120)
  })

  it('a reset by email sends one too', async () => {
    const got = listen()
    const user = await makeUser({ password: 'mat-khau-cu-123' })
    const b = new Browser()
    await b.post('/forgot', { identifier: user.email })
    const token = new URL(outbound.lastLink(user.email)).searchParams.get('token')!
    expect((await b.post('/reset', { token, password: 'mat-khau-moi-456' })).status).toBe(302)
    expect(got).toHaveLength(1)
    expect(await tokenOf(got[0])).toMatchObject({ sub: user.id, reason: 'password' })
  })

  it('signing out everywhere and deleting the account send one', async () => {
    const got = listen()
    const one = await signedIn()
    expect((await one.b.post('/account/signout-all', {})).status).toBe(200)
    const two = await signedIn('mat-khau-xoa-1')
    expect((await two.b.post('/account/delete', { email: two.user.email, password: 'mat-khau-xoa-1' })).status).toBe(200)
    expect(got).toHaveLength(2)
    expect(await tokenOf(got[0])).toMatchObject({ sub: one.user.id, reason: 'signout' })
    expect(await tokenOf(got[1])).toMatchObject({ sub: two.user.id, reason: 'deleted' })
  })

  it('VNLF Social being down does not stop the password change', async () => {
    outbound.answer(BACKCHANNEL, () => {
      throw new Error('connection refused')
    })
    const { user, b } = await signedIn('mat-khau-cu-1')
    expect((await b.post('/account/password', { current: 'mat-khau-cu-1', password: 'mat-khau-moi-1' })).status).toBe(200)
    expect((await new Browser().post('/login', { identifier: user.email, password: 'mat-khau-moi-1' })).status).toBe(302)
  })

  it('discovery says back-channel logout is supported', async () => {
    const res = await new Browser().get('/.well-known/openid-configuration')
    expect(await res.json()).toMatchObject({ backchannel_logout_supported: true, backchannel_logout_session_supported: false })
  })
})
