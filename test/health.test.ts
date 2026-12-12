import { SELF } from 'cloudflare:test'
import { describe, expect, it } from 'vitest'

describe('health', () => {
  it('GET /healthz returns ok and sees D1', async () => {
    const res = await SELF.fetch('https://id.test/healthz')
    expect(res.status).toBe(200)
    expect(await res.json()).toEqual({ ok: true, users: 0 })
  })

  it('the bare address goes to the account page, keeping the language', async () => {
    const res = await SELF.fetch('https://id.test/', { redirect: 'manual' })
    expect(res.status).toBe(302)
    expect(res.headers.get('location')).toBe('/account')
    const en = await SELF.fetch('https://id.test/?lang=en', { redirect: 'manual' })
    expect(en.headers.get('location')).toBe('/account?lang=en')
  })
})
