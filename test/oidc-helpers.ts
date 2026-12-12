import { SELF } from 'cloudflare:test'
import { expect } from 'vitest'
import { base64url } from '../src/lib/crypto'
import { type Browser } from './helpers'

export const APP_CENTER = 'caramos-app-center'
export const LOOPBACK = 'http://127.0.0.1:43123/callback'

export async function pkce() {
  const verifier = base64url(crypto.getRandomValues(new Uint8Array(32)))
  const challenge = base64url(new Uint8Array(await crypto.subtle.digest('SHA-256', new TextEncoder().encode(verifier))))
  return { verifier, challenge }
}

export function authorizePath(p: Record<string, string>) {
  return `/authorize?${new URLSearchParams({ response_type: 'code', scope: 'openid email profile', state: 'st-1', nonce: 'n-1', code_challenge_method: 'S256', ...p })}`
}

// Signs in (session cookie) and returns a code for the client.
export async function codeFor(b: Browser, p: { client_id?: string; redirect_uri?: string; challenge: string; scope?: string }) {
  const res = await b.get(
    authorizePath({ client_id: p.client_id ?? APP_CENTER, redirect_uri: p.redirect_uri ?? LOOPBACK, code_challenge: p.challenge, ...(p.scope ? { scope: p.scope } : {}) }),
  )
  expect(res.status).toBe(302)
  const location = new URL(res.headers.get('location')!)
  expect(location.searchParams.get('state')).toBe('st-1')
  return location.searchParams.get('code')!
}

export async function token(fields: Record<string, string>, auth?: string) {
  return SELF.fetch('https://id.test/token', {
    method: 'POST',
    headers: { 'content-type': 'application/x-www-form-urlencoded', ...(auth ? { authorization: auth } : {}) },
    body: new URLSearchParams(fields),
  })
}
