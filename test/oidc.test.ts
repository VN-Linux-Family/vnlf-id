import { SELF, env } from 'cloudflare:test'
import { decodeJwt } from 'jose'
import { describe, expect, it } from 'vitest'
import { verifyJwt } from '../src/lib/keys'
import { Browser, makeUser } from './helpers'
import { APP_CENTER, LOOPBACK, authorizePath, codeFor, pkce, token } from './oidc-helpers'

async function signedIn() {
  const user = await makeUser({ password: 'mat-khau-123', verified: true })
  const b = new Browser()
  await b.post('/login', { identifier: user.email, password: 'mat-khau-123' })
  return { user, b }
}

describe('OpenID Connect', () => {
  it('a full code flow with PKCE gives tokens whose id_token has the nonce', async () => {
    const { user, b } = await signedIn()
    const { verifier, challenge } = await pkce()
    const code = await codeFor(b, { challenge })
    const res = await token({ grant_type: 'authorization_code', code, redirect_uri: LOOPBACK, client_id: APP_CENTER, code_verifier: verifier })
    expect(res.status).toBe(200)
    expect(res.headers.get('cache-control')).toBe('no-store')
    const body = (await res.json()) as Record<string, string | number>
    expect(body).toMatchObject({ token_type: 'Bearer', expires_in: 900 })
    expect(body.refresh_token).toBeUndefined()
    const id = await verifyJwt(env, String(body.id_token), APP_CENTER)
    expect(id).toMatchObject({ sub: user.id, nonce: 'n-1', email: user.email, email_verified: true })
    expect(await verifyJwt(env, String(body.access_token), APP_CENTER)).toMatchObject({ sub: user.id, scope: 'openid email profile' })

    const info = await SELF.fetch('https://id.test/userinfo', { headers: { authorization: `Bearer ${body.access_token}` } })
    expect(await info.json()).toMatchObject({ sub: user.id, email: user.email, email_verified: true, name: user.display_name })
  })

  it('a code works once', async () => {
    const { b } = await signedIn()
    const { verifier, challenge } = await pkce()
    const code = await codeFor(b, { challenge })
    const fields = { grant_type: 'authorization_code', code, redirect_uri: LOOPBACK, client_id: APP_CENTER, code_verifier: verifier }
    expect((await token(fields)).status).toBe(200)
    const again = await token(fields)
    expect(again.status).toBe(400)
    expect(await again.json()).toMatchObject({ error: 'invalid_grant' })
  })

  it('a wrong code_verifier is invalid_grant', async () => {
    const { b } = await signedIn()
    const { challenge } = await pkce()
    const other = await pkce()
    const code = await codeFor(b, { challenge })
    const res = await token({ grant_type: 'authorization_code', code, redirect_uri: LOOPBACK, client_id: APP_CENTER, code_verifier: other.verifier })
    expect(await res.json()).toMatchObject({ error: 'invalid_grant' })
  })

  it('a code for another redirect uri or client is invalid_grant', async () => {
    const { b } = await signedIn()
    const { verifier, challenge } = await pkce()
    const code = await codeFor(b, { challenge })
    const res = await token({ grant_type: 'authorization_code', code, redirect_uri: 'http://127.0.0.1:43124/callback', client_id: APP_CENTER, code_verifier: verifier })
    expect(await res.json()).toMatchObject({ error: 'invalid_grant' })
  })

  it('plain PKCE is refused', async () => {
    const { b } = await signedIn()
    const res = await b.get(authorizePath({ client_id: APP_CENTER, redirect_uri: LOOPBACK, code_challenge: 'x'.repeat(43), code_challenge_method: 'plain' }))
    expect(res.status).toBe(302)
    expect(new URL(res.headers.get('location')!).searchParams.get('error')).toBe('invalid_request')
  })

  it('redirect uri tricks never redirect', async () => {
    const { b } = await signedIn()
    const { challenge } = await pkce()
    const cases: [string, string][] = [
      [APP_CENTER, 'http://127.0.0.1:8000/callback/../x'],
      [APP_CENTER, 'http://127.0.0.1.evil.com/callback'],
      [APP_CENTER, 'http://evil@127.0.0.1:8000/callback'],
      [APP_CENTER, 'http://localhost:8000/callback'],
      ['apps-site', 'https://apps-api.vietnamlinuxfamily.net/api/auth/vnlf/callback?x=1'],
      ['no-such-client', LOOPBACK],
    ]
    for (const [client_id, redirect_uri] of cases) {
      const res = await b.get(authorizePath({ client_id, redirect_uri, code_challenge: challenge }))
      expect(res.status, redirect_uri).toBe(400)
      expect(res.headers.get('location')).toBeNull()
      expect(await res.text()).toContain('invalid_request')
    }
  })

  it('loopback any port works for the app center', async () => {
    const { b } = await signedIn()
    const { challenge } = await pkce()
    for (const port of [1024, 65535]) {
      const res = await b.get(authorizePath({ client_id: APP_CENTER, redirect_uri: `http://127.0.0.1:${port}/callback`, code_challenge: challenge }))
      expect(res.status).toBe(302)
    }
    for (const port of [80, 70000]) {
      const res = await b.get(authorizePath({ client_id: APP_CENTER, redirect_uri: `http://127.0.0.1:${port}/callback`, code_challenge: challenge }))
      expect(res.status).toBe(400)
    }
  })

  it('a confidential client without its secret is invalid_client', async () => {
    const { b } = await signedIn()
    const { verifier, challenge } = await pkce()
    const redirect = 'https://apps-api.vietnamlinuxfamily.net/api/auth/vnlf/callback'
    const code = await codeFor(b, { client_id: 'apps-site', redirect_uri: redirect, challenge })
    const fields = { grant_type: 'authorization_code', code, redirect_uri: redirect, client_id: 'apps-site', code_verifier: verifier }
    const res = await token(fields)
    expect(res.status).toBe(401)
    expect(await res.json()).toMatchObject({ error: 'invalid_client' })
    const wrong = await token(fields, `Basic ${btoa('apps-site:wrong')}`)
    expect(wrong.status).toBe(401)
    const ok = await token(fields, `Basic ${btoa('apps-site:apps-secret')}`)
    expect(ok.status).toBe(200)
  })

  it('signed out, authorize sends to login and back', async () => {
    const { challenge } = await pkce()
    const path = authorizePath({ client_id: APP_CENTER, redirect_uri: LOOPBACK, code_challenge: challenge, ui_locales: 'en' })
    const res = await new Browser().get(path)
    expect(res.status).toBe(302)
    const login = new URL(res.headers.get('location')!, 'https://id.test')
    expect(login.pathname).toBe('/login')
    expect(login.searchParams.get('return_to')).toBe(path)
    expect(login.searchParams.get('ui_locales')).toBe('en')
  })

  it('ui_locales=en shows the sign-in page in English', async () => {
    const { challenge } = await pkce()
    const b = new Browser()
    const res = await b.get(authorizePath({ client_id: APP_CENTER, redirect_uri: LOOPBACK, code_challenge: challenge, ui_locales: 'en' }))
    const page = await b.get(res.headers.get('location')!)
    expect(await page.text()).toContain('Sign in')
  })

  it('prompt=login asks for the password again', async () => {
    const { b } = await signedIn()
    const { challenge } = await pkce()
    const res = await b.get(authorizePath({ client_id: APP_CENTER, redirect_uri: LOOPBACK, code_challenge: challenge, prompt: 'login' }))
    expect(new URL(res.headers.get('location')!, 'https://id.test').pathname).toBe('/login')
  })

  it('discovery lists the endpoints and S256 only', async () => {
    const d = (await (await SELF.fetch('https://id.test/.well-known/openid-configuration')).json()) as Record<string, unknown>
    expect(d).toMatchObject({
      issuer: 'https://id.test',
      authorization_endpoint: 'https://id.test/authorize',
      token_endpoint: 'https://id.test/token',
      userinfo_endpoint: 'https://id.test/userinfo',
      jwks_uri: 'https://id.test/jwks.json',
      code_challenge_methods_supported: ['S256'],
      response_types_supported: ['code'],
      id_token_signing_alg_values_supported: ['ES256'],
    })
    const jwks = (await (await SELF.fetch('https://id.test/jwks.json')).json()) as { keys: unknown[] }
    expect(jwks.keys).toHaveLength(1)
  })

  it('a token for a disabled account stops working at userinfo', async () => {
    const { user, b } = await signedIn()
    const { verifier, challenge } = await pkce()
    const code = await codeFor(b, { challenge })
    const body = (await (await token({ grant_type: 'authorization_code', code, redirect_uri: LOOPBACK, client_id: APP_CENTER, code_verifier: verifier })).json()) as { access_token: string }
    await env.DB.prepare("UPDATE users SET status = 'disabled' WHERE id = ?").bind(user.id).run()
    const info = await SELF.fetch('https://id.test/userinfo', { headers: { authorization: `Bearer ${body.access_token}` } })
    expect(info.status).toBe(401)
    expect(decodeJwt(body.access_token).sub).toBe(user.id)
  })
})

describe('pages and clients', () => {
  it('pages allow a form to go on to the clients after sign-in', async () => {
    const csp = (await new Browser().get('/login')).headers.get('content-security-policy')!
    const formAction = csp.split(';').find((d) => d.trim().startsWith('form-action'))!
    expect(formAction).toContain("'self'")
    expect(formAction).toContain('https://apps-api.vietnamlinuxfamily.net')
    // The client's callback sends the person on to its site: the last hop of the form's redirects.
    expect(formAction).toContain('https://apps.vietnamlinuxfamily.net')
    expect(formAction).toContain('https://vietnamlinuxfamily.net')
    expect(formAction).toContain('http://127.0.0.1:*')
  })
})

describe('legacy ids for clients', () => {
  const APPS_REDIRECT = 'https://apps-api.vietnamlinuxfamily.net/api/auth/vnlf/callback'

  async function tokensFor(b: Browser, client: string, redirect: string, secret?: string) {
    const { verifier, challenge } = await pkce()
    const code = await codeFor(b, { client_id: client, redirect_uri: redirect, challenge })
    const res = await token(
      { grant_type: 'authorization_code', code, redirect_uri: redirect, client_id: client, code_verifier: verifier },
      secret ? `Basic ${btoa(`${client}:${secret}`)}` : undefined,
    )
    expect(res.status).toBe(200)
    return (await res.json()) as { id_token: string; access_token: string }
  }

  it('apps-site id token carries the apps legacy_id', async () => {
    const { user, b } = await signedIn()
    await env.DB.prepare("INSERT INTO legacy_ids (source, legacy_id, user_id) VALUES ('apps', 'a-77', ?)").bind(user.id).run()
    const t = await tokensFor(b, 'apps-site', APPS_REDIRECT, 'apps-secret')
    expect(decodeJwt(t.id_token).legacy_id).toBe('a-77')
  })

  it('App Center access token carries the apps legacy_id', async () => {
    const { user, b } = await signedIn()
    await env.DB.prepare("INSERT INTO legacy_ids (source, legacy_id, user_id) VALUES ('apps', 'a-78', ?)").bind(user.id).run()
    await env.DB.prepare("INSERT INTO legacy_ids (source, legacy_id, user_id) VALUES ('vnlf', 'v-78', ?)").bind(user.id).run()
    const t = await tokensFor(b, APP_CENTER, LOOPBACK)
    expect(decodeJwt(t.access_token).legacy_id).toBe('a-78')
  })

  it('no legacy row, no claim', async () => {
    const { b } = await signedIn()
    const t = await tokensFor(b, 'apps-site', APPS_REDIRECT, 'apps-secret')
    expect('legacy_id' in decodeJwt(t.id_token)).toBe(false)
    expect('legacy_id' in decodeJwt(t.access_token)).toBe(false)
  })

  it('dev client accepts the apps callback path', async () => {
    const { b } = await signedIn()
    const { challenge } = await pkce()
    const ok = await b.get(authorizePath({ client_id: 'dev', redirect_uri: 'http://127.0.0.1:8787/api/auth/vnlf/callback', code_challenge: challenge }))
    expect(ok.status).toBe(302)
    expect(new URL(ok.headers.get('location')!).searchParams.get('code')).toBeTruthy()
    const bad = await b.get(authorizePath({ client_id: 'dev', redirect_uri: 'http://127.0.0.1:8787/api/x', code_challenge: challenge }))
    expect(bad.status).toBe(400)
    const appCenter = await b.get(authorizePath({ client_id: APP_CENTER, redirect_uri: 'http://127.0.0.1:8787/api/auth/vnlf/callback', code_challenge: challenge }))
    expect(appCenter.status).toBe(400)
  })
})
