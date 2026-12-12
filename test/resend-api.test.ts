import { SELF } from 'cloudflare:test'
import { describe, expect, it } from 'vitest'
import { makeUser } from './helpers'
import { APP_CENTER, token } from './oidc-helpers'
import { outbound } from './outbound'

// The App Center's "Send the confirmation email again", with its access token: no browser needed.
async function accessFor(email: string) {
  const res = await token({ grant_type: 'password', client_id: APP_CENTER, username: email, password: 'mat-khau-123', scope: 'openid email' })
  return ((await res.json()) as { access_token: string }).access_token
}
const resend = (access: string, lang = 'vi') =>
  SELF.fetch(`https://id.test/api/resend-verify?lang=${lang}`, { method: 'POST', headers: { authorization: `Bearer ${access}` } })

describe('resend the confirmation email with an access token', () => {
  it('sends one in the asked language, then waits 5 minutes', async () => {
    const user = await makeUser({ password: 'mat-khau-123' })
    const access = await accessFor(user.email)
    const first = await resend(access, 'en')
    expect(first.status).toBe(200)
    expect(first.headers.get('cache-control')).toBe('no-store')
    expect(await first.json()).toEqual({ email_verified: false, sent: true })
    expect(outbound.sent.map((m) => m.to)).toEqual([user.email])
    expect(outbound.sent[0].subject).toMatch(/confirm/i)
    expect(outbound.lastLink(user.email)).toContain('/verify?token=')
    expect(await (await resend(access)).json()).toEqual({ email_verified: false, sent: false })
    expect(outbound.sent).toHaveLength(1)
  })

  it('a confirmed email sends nothing', async () => {
    const user = await makeUser({ password: 'mat-khau-123', verified: true })
    expect(await (await resend(await accessFor(user.email))).json()).toEqual({ email_verified: true, sent: false })
    expect(outbound.sent).toHaveLength(0)
  })

  it('needs a valid access token', async () => {
    expect((await SELF.fetch('https://id.test/api/resend-verify', { method: 'POST' })).status).toBe(401)
    expect((await resend('not-a-token')).status).toBe(401)
  })
})
