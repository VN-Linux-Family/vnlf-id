import { Hono } from 'hono'
import { backup, purgeExpired } from './backup'
import type { Env } from './env'
import { account } from './pages/account'
import { confirmEmail } from './pages/confirmEmail'
import { login } from './pages/login'
import { register } from './pages/register'
import { reset } from './pages/reset'
import { verify } from './pages/verify'
import { upstream } from './upstream/oauth'
import { authorize } from './oidc/authorize'
import { discovery } from './oidc/discovery'
import { revoke } from './oidc/revoke'
import { token } from './oidc/token'
import { userinfo } from './oidc/userinfo'

export const app = new Hono<{ Bindings: Env }>()

app.get('/healthz', async (c) => {
  const row = await c.env.DB.prepare('SELECT COUNT(*) AS n FROM users').first<{ n: number }>()
  return c.json({ ok: true, users: row?.n ?? 0 })
})

// Nothing lives at the bare address; people who type it (mails and apps say "id.vietnamlinuxfamily.net") want their account.
app.get('/', (c) => {
  const lang = c.req.query('lang')
  return c.redirect(lang === 'vi' || lang === 'en' ? `/account?lang=${lang}` : '/account', 302)
})
app.route('/', login)
app.route('/', account)
app.route('/', register)
app.route('/', verify)
app.route('/', reset)
app.route('/', confirmEmail)
app.route('/', upstream)
app.route('/', discovery)
app.route('/', authorize)
app.route('/', token)
app.route('/', userinfo)
app.route('/', revoke)

export default {
  fetch: app.fetch,
  async scheduled(controller: ScheduledController, env: Env, _ctx: ExecutionContext) {
    await purgeExpired(env.DB)
    await backup(env, new Date(controller.scheduledTime))
  },
}
