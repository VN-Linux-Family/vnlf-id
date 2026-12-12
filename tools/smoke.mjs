// End-to-end check of the App Center flow against a running VNLF ID: sign in through the form like a
// browser, take the code from the loopback redirect, then token, userinfo and a refresh.
// Prints ok/fail per step, never a token or the password.
//   node tools/smoke.mjs --issuer https://id.vietnamlinuxfamily.net --email you@example.com --password-file pw.txt [--register "Tên"]
import { createHash, randomBytes } from 'node:crypto'
import { readFileSync } from 'node:fs'
import { parseArgs } from 'node:util'

const { values: a } = parseArgs({ options: { issuer: { type: 'string' }, email: { type: 'string' }, 'password-file': { type: 'string' }, register: { type: 'string' } } })
if (!a.issuer || !a.email || !a['password-file']) {
  console.error('usage: smoke.mjs --issuer URL --email EMAIL --password-file FILE [--register NAME]')
  process.exit(2)
}
const issuer = a.issuer.replace(/\/$/, '')
const password = readFileSync(a['password-file'], 'utf8').trim()
const client = 'caramos-app-center'
const redirect = `http://127.0.0.1:${20000 + (randomBytes(2).readUInt16BE() % 40000)}/callback`
const b64 = (buf) => buf.toString('base64url')
const jar = new Map()
let failed = false

function step(name, ok, detail = '') {
  console.log(`${ok ? 'ok  ' : 'FAIL'} ${name}${detail ? ` (${detail})` : ''}`)
  if (!ok) failed = true
  return ok
}

async function go(path, init = {}) {
  const headers = { ...(init.headers ?? {}), cookie: [...jar].map(([k, v]) => `${k}=${v}`).join('; ') }
  const res = await fetch(new URL(path, issuer), { ...init, headers, redirect: 'manual' })
  for (const line of res.headers.getSetCookie()) {
    const [pair] = line.split(';')
    const at = pair.indexOf('=')
    jar.set(pair.slice(0, at), pair.slice(at + 1))
  }
  return res
}

const form = (fields) => ({ method: 'POST', headers: { 'content-type': 'application/x-www-form-urlencoded' }, body: new URLSearchParams(fields) })

const discovery = await (await fetch(`${issuer}/.well-known/openid-configuration`)).json()
step('discovery', discovery.issuer === issuer && discovery.code_challenge_methods_supported?.join() === 'S256')

const page = await go('/login')
const csrf = (await page.text()).match(/name="csrf" value="([^"]+)"/)?.[1]
step('sign-in page', page.status === 200 && !!csrf)

if (a.register) {
  const r = await go('/register', form({ csrf, email: a.email, display_name: a.register, password }))
  step('register', r.status === 302, String(r.status))
}

const verifier = b64(randomBytes(32))
const challenge = b64(createHash('sha256').update(verifier).digest())
const authorize = `/authorize?${new URLSearchParams({ response_type: 'code', client_id: client, redirect_uri: redirect, scope: 'openid email profile offline_access', state: 'smoke', nonce: 'smoke-nonce', code_challenge: challenge, code_challenge_method: 'S256' })}`
const login = await go('/login', form({ csrf, identifier: a.email, password, return_to: authorize }))
step('sign in', login.status === 302, String(login.status))

const auth = await go(login.headers.get('location') ?? authorize)
const back = new URL(auth.headers.get('location') ?? 'http://invalid/')
const code = back.searchParams.get('code')
step('authorize redirects to the loopback with a code', back.origin + back.pathname === redirect && !!code && back.searchParams.get('state') === 'smoke')

const tok = await fetch(`${issuer}/token`, form({ grant_type: 'authorization_code', code: code ?? '', redirect_uri: redirect, client_id: client, code_verifier: verifier }))
const tokens = await tok.json()
step('token', tok.status === 200 && !!tokens.access_token && !!tokens.id_token && !!tokens.refresh_token, String(tok.status))

const info = await fetch(`${issuer}/userinfo`, { headers: { authorization: `Bearer ${tokens.access_token}` } })
const me = await info.json()
step('userinfo', info.status === 200 && me.email === a.email.trim().toLowerCase())

const ref = await fetch(`${issuer}/token`, form({ grant_type: 'refresh_token', refresh_token: tokens.refresh_token ?? '', client_id: client }))
const next = await ref.json()
step('refresh', ref.status === 200 && !!next.refresh_token && next.refresh_token !== tokens.refresh_token, String(ref.status))

await fetch(`${issuer}/revoke`, form({ token: next.refresh_token ?? '', client_id: client }))
process.exit(failed ? 1 : 0)
