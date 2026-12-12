import { Hono } from 'hono'
import type { Env } from './env'
import { account } from './pages/account'
import { confirmEmail } from './pages/confirmEmail'
import { login } from './pages/login'
import { register } from './pages/register'
import { reset } from './pages/reset'
import { verify } from './pages/verify'
import { upstream } from './upstream/oauth'

export const app = new Hono<{ Bindings: Env }>()

app.get('/healthz', async (c) => {
  const row = await c.env.DB.prepare('SELECT COUNT(*) AS n FROM users').first<{ n: number }>()
  return c.json({ ok: true, users: row?.n ?? 0 })
})

app.route('/', login)
app.route('/', account)
app.route('/', register)
app.route('/', verify)
app.route('/', reset)
app.route('/', confirmEmail)
app.route('/', upstream)

export default {
  fetch: app.fetch,
  async scheduled(_controller: ScheduledController, _env: Env, _ctx: ExecutionContext) {},
}
