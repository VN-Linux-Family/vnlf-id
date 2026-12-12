import { Hono } from 'hono'
import type { Env } from '../env'
import { familyOf, revokeFamily } from '../store/refresh'
import { authenticateClient, oauthError } from './token'

export const revoke = new Hono<{ Bindings: Env }>()

// RFC 7009: always 200 for a known client, whether or not the token was ours.
revoke.post('/revoke', async (c) => {
  const body = await c.req.parseBody()
  const form: Record<string, string> = {}
  for (const [k, v] of Object.entries(body)) if (typeof v === 'string') form[k] = v
  const client = authenticateClient(c, form)
  if (!client) return oauthError(c, 'invalid_client', 401)
  const family = form.token ? await familyOf(c.env.DB, form.token, client.id) : null
  if (family) await revokeFamily(c.env.DB, family)
  c.header('Cache-Control', 'no-store')
  return c.body(null, 200)
})
