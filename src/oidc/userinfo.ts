import { type Context, Hono } from 'hono'
import { clients } from '../clients'
import type { Env } from '../env'
import { verifyJwt } from '../lib/keys'
import { findById } from '../store/users'
import { userClaims } from './tokens'

type C = Context<{ Bindings: Env }>

export const userinfo = new Hono<{ Bindings: Env }>()

function invalid(c: C) {
  c.header('WWW-Authenticate', 'Bearer error="invalid_token"')
  return c.json({ error: 'invalid_token' }, 401)
}

async function handler(c: C) {
  const auth = c.req.header('authorization')
  if (!auth?.startsWith('Bearer ')) return invalid(c)
  const payload = await verifyJwt(c.env, auth.slice(7), clients(c.env).map((x) => x.id), 'at+jwt')
  if (!payload?.sub) return invalid(c)
  const user = await findById(c.env.DB, payload.sub)
  if (!user || user.status !== 'active') return invalid(c)
  c.header('Cache-Control', 'no-store')
  return c.json(userClaims(user, String(payload.scope ?? '')))
}

userinfo.get('/userinfo', handler)
userinfo.post('/userinfo', handler)
