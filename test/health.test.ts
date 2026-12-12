import { SELF } from 'cloudflare:test'
import { describe, expect, it } from 'vitest'

describe('health', () => {
  it('GET /healthz returns ok and sees D1', async () => {
    const res = await SELF.fetch('https://id.test/healthz')
    expect(res.status).toBe(200)
    expect(await res.json()).toEqual({ ok: true, users: 0 })
  })
})
