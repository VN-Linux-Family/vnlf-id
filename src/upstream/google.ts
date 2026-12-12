import type { Env } from '../env'
import { type Provider, getJson, postForm } from './provider'

type Discovery = { authorization_endpoint: string; token_endpoint: string; userinfo_endpoint: string }

const DISCOVERY = 'https://accounts.google.com/.well-known/openid-configuration'

async function discovery(env: Env): Promise<Discovery> {
  const cached = await env.LIMITS.get<Discovery>('google:discovery', 'json')
  if (cached) return cached
  const res = await fetch(DISCOVERY, { signal: AbortSignal.timeout(8000) })
  if (!res.ok) throw new Error(`google discovery answered ${res.status}`)
  const d = (await res.json()) as Discovery
  const keep = { authorization_endpoint: d.authorization_endpoint, token_endpoint: d.token_endpoint, userinfo_endpoint: d.userinfo_endpoint }
  await env.LIMITS.put('google:discovery', JSON.stringify(keep), { expirationTtl: 86400 })
  return keep
}

export function googleProvider(env: Env): Provider {
  return {
    key: 'google',
    label: 'Google',
    configured: !!(env.GOOGLE_CLIENT_ID && env.GOOGLE_CLIENT_SECRET),
    async authorizeUrl({ redirectUri, state, challenge }) {
      const url = new URL((await discovery(env)).authorization_endpoint)
      url.search = new URLSearchParams({
        client_id: env.GOOGLE_CLIENT_ID!,
        redirect_uri: redirectUri,
        response_type: 'code',
        scope: 'openid email profile',
        state,
        code_challenge: challenge,
        code_challenge_method: 'S256',
        prompt: 'select_account',
      }).toString()
      return url.toString()
    },
    async exchange({ code, verifier, redirectUri }) {
      const d = await discovery(env)
      const token = await postForm(d.token_endpoint, {
        grant_type: 'authorization_code',
        code,
        redirect_uri: redirectUri,
        client_id: env.GOOGLE_CLIENT_ID!,
        client_secret: env.GOOGLE_CLIENT_SECRET!,
        code_verifier: verifier,
      })
      const info = await getJson(d.userinfo_endpoint, String(token.access_token))
      if (typeof info.sub !== 'string' || !info.sub) throw new Error('google gave no sub')
      return {
        id: info.sub,
        email: typeof info.email === 'string' ? info.email : null,
        emailVerified: info.email_verified === true,
        name: typeof info.name === 'string' ? info.name : '',
      }
    },
  }
}
