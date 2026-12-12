import type { Env } from '../env'
import { type Provider, getJson, postForm } from './provider'

export function discordProvider(env: Env): Provider {
  return {
    key: 'discord',
    label: 'Discord',
    configured: !!(env.DISCORD_CLIENT_ID && env.DISCORD_CLIENT_SECRET),
    async authorizeUrl({ redirectUri, state, challenge }) {
      const url = new URL('https://discord.com/oauth2/authorize')
      url.search = new URLSearchParams({
        client_id: env.DISCORD_CLIENT_ID!,
        redirect_uri: redirectUri,
        response_type: 'code',
        scope: 'identify email',
        state,
        code_challenge: challenge,
        code_challenge_method: 'S256',
        prompt: 'none',
      }).toString()
      return url.toString()
    },
    async exchange({ code, verifier, redirectUri }) {
      const token = await postForm('https://discord.com/api/oauth2/token', {
        grant_type: 'authorization_code',
        code,
        redirect_uri: redirectUri,
        client_id: env.DISCORD_CLIENT_ID!,
        client_secret: env.DISCORD_CLIENT_SECRET!,
        code_verifier: verifier,
      })
      const me = await getJson('https://discord.com/api/users/@me', String(token.access_token))
      if (typeof me.id !== 'string' || !me.id) throw new Error('discord gave no id')
      const name = typeof me.global_name === 'string' && me.global_name ? me.global_name : String(me.username ?? '')
      return { id: me.id, email: typeof me.email === 'string' ? me.email : null, emailVerified: me.verified === true, name }
    },
  }
}
