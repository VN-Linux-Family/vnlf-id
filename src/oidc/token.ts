import { type Context, Hono } from 'hono'
import { type Client, clientSecret, findClient } from '../clients'
import type { Env } from '../env'
import { base64url, safeEqual } from '../lib/crypto'
import { useCode } from '../store/codes'
import { findById } from '../store/users'
import { issueRefresh, rotateRefresh } from '../store/refresh'
import { hasScope, issueTokens } from './tokens'

type C = Context<{ Bindings: Env }>

export const token = new Hono<{ Bindings: Env }>()

export function oauthError(c: C, error: string, status: 400 | 401 = 400, description?: string) {
  c.header('Cache-Control', 'no-store')
  c.header('Pragma', 'no-cache')
  if (status === 401) c.header('WWW-Authenticate', 'Basic realm="vnlf-id"')
  return c.json({ error, ...(description ? { error_description: description } : {}) }, status)
}

// client_secret_basic, client_secret_post, or none for the public client (RFC 6749 §2.3.1).
export function authenticateClient(c: C, form: Record<string, string>): Client | null {
  let id = form.client_id
  let secret = form.client_secret
  const auth = c.req.header('authorization')
  if (auth?.startsWith('Basic ')) {
    try {
      const [u, p] = atob(auth.slice(6)).split(':')
      id = decodeURIComponent(u)
      secret = decodeURIComponent(p ?? '')
    } catch {
      return null
    }
  }
  const client = findClient(c.env, id)
  if (!client) return null
  if (client.kind === 'public') return secret ? null : client
  const expected = clientSecret(c.env, client.id)
  return expected && secret && safeEqual(secret, expected) ? client : null
}

async function pkceMatches(verifier: string, challenge: string): Promise<boolean> {
  if (!/^[A-Za-z0-9._~-]{43,128}$/.test(verifier)) return false
  const digest = base64url(new Uint8Array(await crypto.subtle.digest('SHA-256', new TextEncoder().encode(verifier))))
  return safeEqual(digest, challenge)
}

export type GrantHandler = (c: C, client: Client, form: Record<string, string>) => Promise<Response>

export const grants: Record<string, GrantHandler> = {
  async authorization_code(c, client, form) {
    const row = await useCode(c.env.DB, form.code ?? '')
    if (!row || row.client_id !== client.id || row.redirect_uri !== form.redirect_uri) return oauthError(c, 'invalid_grant')
    if (!(await pkceMatches(form.code_verifier ?? '', row.code_challenge))) return oauthError(c, 'invalid_grant')
    const user = await findById(c.env.DB, row.user_id)
    if (!user || user.status !== 'active') return oauthError(c, 'invalid_grant')
    const tokens = await issueTokens(c.env, { user, clientId: client.id, scope: row.scope, nonce: row.nonce, authTime: row.auth_time })
    const refresh_token = hasScope(row.scope, 'offline_access')
      ? await issueRefresh(c.env.DB, { client_id: client.id, user_id: user.id, scope: row.scope, auth_time: row.auth_time })
      : undefined
    c.header('Cache-Control', 'no-store')
    c.header('Pragma', 'no-cache')
    return c.json({ ...tokens, ...(refresh_token ? { refresh_token } : {}) })
  },

  async refresh_token(c, client, form) {
    const rotated = await rotateRefresh(c.env.DB, form.refresh_token ?? '', client.id)
    if (typeof rotated === 'string') return oauthError(c, 'invalid_grant')
    const user = await findById(c.env.DB, rotated.user_id)
    if (!user || user.status !== 'active') return oauthError(c, 'invalid_grant')
    const tokens = await issueTokens(c.env, { user, clientId: client.id, scope: rotated.scope, authTime: rotated.auth_time })
    c.header('Cache-Control', 'no-store')
    c.header('Pragma', 'no-cache')
    return c.json({ ...tokens, refresh_token: rotated.token })
  },
}

token.post('/token', async (c) => {
  const body = await c.req.parseBody()
  const form: Record<string, string> = {}
  for (const [k, v] of Object.entries(body)) if (typeof v === 'string') form[k] = v
  const client = authenticateClient(c, form)
  if (!client) return oauthError(c, 'invalid_client', 401)
  const grant = grants[form.grant_type ?? '']
  if (!grant) return oauthError(c, 'unsupported_grant_type')
  return grant(c, client, form)
})
