import { Hono } from 'hono'
import type { Env } from './env'

export const app = new Hono<{ Bindings: Env }>()

app.get('/healthz', async (c) => {
  const row = await c.env.DB.prepare('SELECT COUNT(*) AS n FROM users').first<{ n: number }>()
  return c.json({ ok: true, users: row?.n ?? 0 })
})

export default {
  fetch: app.fetch,
  async scheduled(_controller: ScheduledController, _env: Env, _ctx: ExecutionContext) {},
}
