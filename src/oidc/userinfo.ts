import { type Context, Hono } from 'hono'
import { clients } from '../clients'
import type { Env } from '../env'
import { verifyJwt } from '../lib/keys'
import { pickLocale } from '../lib/i18n'
import { sendVerifyLink } from '../pages/register'
import { type User, findById } from '../store/users'
import { userClaims } from './tokens'

type C = Context<{ Bindings: Env }>

export const userinfo = new Hono<{ Bindings: Env }>()

function invalid(c: C) {
  c.header('WWW-Authenticate', 'Bearer error="invalid_token"')
  return c.json({ error: 'invalid_token' }, 401)
}

// The active account an access token (any client's) belongs to, with the token's scope.
async function bearerUser(c: C): Promise<{ user: User; scope: string } | null> {
  const auth = c.req.header('authorization')
  if (!auth?.startsWith('Bearer ')) return null
  const payload = await verifyJwt(c.env, auth.slice(7), clients(c.env).map((x) => x.id), 'at+jwt')
  if (!payload?.sub) return null
  const user = await findById(c.env.DB, payload.sub)
  if (!user || user.status !== 'active') return null
  return { user, scope: String(payload.scope ?? '') }
}

async function handler(c: C) {
  const me = await bearerUser(c)
  if (!me) return invalid(c)
  c.header('Cache-Control', 'no-store')
  return c.json(userClaims(me.user, me.scope))
}

userinfo.get('/userinfo', handler)
userinfo.post('/userinfo', handler)

// The App Center's "Send the confirmation email again" (it signs in without a browser): one email every 5
// minutes, in ?lang=. A form post cannot carry the bearer header, so no CSRF check is needed.
userinfo.post('/api/resend-verify', async (c) => {
  const me = await bearerUser(c)
  if (!me) return invalid(c)
  const sent = me.user.email_verified ? false : await sendVerifyLink(c, pickLocale(c), me.user)
  c.header('Cache-Control', 'no-store')
  return c.json({ email_verified: me.user.email_verified, sent })
})
