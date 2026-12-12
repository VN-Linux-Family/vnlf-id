import { SELF, env } from 'cloudflare:test'
import { describe, expect, it } from 'vitest'
import { sha256Hex } from '../src/lib/crypto'
import { Browser, makeUser } from './helpers'
import { APP_CENTER, LOOPBACK, codeFor, pkce, token } from './oidc-helpers'

type Tokens = { access_token: string; id_token: string; refresh_token?: string; error?: string }

async function firstTokens(scope = 'openid email offline_access') {
  const user = await makeUser({ password: 'mat-khau-123', verified: true })
  const b = new Browser()
  await b.post('/login', { identifier: user.email, password: 'mat-khau-123' })
  const { verifier, challenge } = await pkce()
  const code = await codeFor(b, { challenge, scope })
  const res = await token({ grant_type: 'authorization_code', code, redirect_uri: LOOPBACK, client_id: APP_CENTER, code_verifier: verifier })
  return { user, b, tokens: (await res.json()) as Tokens }
}

const refresh = (rt: string) => token({ grant_type: 'refresh_token', refresh_token: rt, client_id: APP_CENTER })

async function ageRotation(rt: string, seconds: number) {
  await env.DB.prepare('UPDATE refresh_tokens SET rotated_at = rotated_at - ? WHERE id_hash = ?').bind(seconds, await sha256Hex(rt)).run()
}

describe('refresh tokens', () => {
  it('refresh is only issued with offline_access', async () => {
    expect((await firstTokens('openid email')).tokens.refresh_token).toBeUndefined()
    expect((await firstTokens()).tokens.refresh_token).toMatch(/^[A-Za-z0-9_-]{43}$/)
  })

  it('refresh gives a new pair and the old one stops working after 30 s', async () => {
    const { tokens } = await firstTokens()
    const res = await refresh(tokens.refresh_token!)
    expect(res.status).toBe(200)
    const next = (await res.json()) as Tokens
    expect(next.refresh_token).toBeDefined()
    expect(next.refresh_token).not.toBe(tokens.refresh_token)
    expect(next.access_token).toBeDefined()
    await ageRotation(tokens.refresh_token!, 31)
    expect(await (await refresh(tokens.refresh_token!)).json()).toMatchObject({ error: 'invalid_grant' })
  })

  it('two refreshes within 30 s both succeed', async () => {
    const { tokens } = await firstTokens()
    const [a, b] = [await refresh(tokens.refresh_token!), await refresh(tokens.refresh_token!)]
    expect([a.status, b.status]).toEqual([200, 200])
    const second = (await b.json()) as Tokens
    expect((await refresh(second.refresh_token!)).status).toBe(200)
  })

  it('a reuse after 30 s revokes the chain', async () => {
    const { tokens } = await firstTokens()
    const next = (await (await refresh(tokens.refresh_token!)).json()) as Tokens
    await ageRotation(tokens.refresh_token!, 31)
    expect((await refresh(tokens.refresh_token!)).status).toBe(400)
    expect(await (await refresh(next.refresh_token!)).json()).toMatchObject({ error: 'invalid_grant' })
  })

  it('a refresh token works only for its own client', async () => {
    const { tokens } = await firstTokens()
    const res = await token({ grant_type: 'refresh_token', refresh_token: tokens.refresh_token! }, `Basic ${btoa('apps-site:apps-secret')}`)
    expect(await res.json()).toMatchObject({ error: 'invalid_grant' })
  })

  it('a disabled account cannot refresh', async () => {
    const { user, tokens } = await firstTokens()
    await env.DB.prepare("UPDATE users SET status = 'disabled' WHERE id = ?").bind(user.id).run()
    expect(await (await refresh(tokens.refresh_token!)).json()).toMatchObject({ error: 'invalid_grant' })
  })

  it('revoke ends the chain', async () => {
    const { tokens } = await firstTokens()
    const next = (await (await refresh(tokens.refresh_token!)).json()) as Tokens
    const res = await SELF.fetch('https://id.test/revoke', {
      method: 'POST',
      headers: { 'content-type': 'application/x-www-form-urlencoded' },
      body: new URLSearchParams({ token: tokens.refresh_token!, client_id: APP_CENTER }),
    })
    expect(res.status).toBe(200)
    expect(await (await refresh(next.refresh_token!)).json()).toMatchObject({ error: 'invalid_grant' })
  })
})

describe('logout', () => {
  it('logout redirects only to registered uris', async () => {
    const { b } = await firstTokens()
    const ok = await b.get(`/logout?client_id=apps-site&post_logout_redirect_uri=${encodeURIComponent('https://apps.vietnamlinuxfamily.net/')}&state=s1`)
    expect(ok.status).toBe(302)
    expect(ok.headers.get('location')).toBe('https://apps.vietnamlinuxfamily.net/?state=s1')
    expect((await b.get('/account')).status).toBe(302)

    const evil = await new Browser().get(`/logout?client_id=apps-site&post_logout_redirect_uri=${encodeURIComponent('https://evil.example/')}`)
    expect(evil.status).toBe(200)
    expect(evil.headers.get('location')).toBeNull()
  })
})
