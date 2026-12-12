import { env } from 'cloudflare:test'
import { createUser } from '../src/store/users'

let n = 0

// A fresh account with a unique email; extra columns are set straight in D1.
export async function makeUser(over: { email?: string; password?: string; username?: string; verified?: boolean } = {}) {
  n += 1
  const user = await createUser(env.DB, {
    email: over.email ?? `user${n}-${crypto.randomUUID().slice(0, 8)}@example.com`,
    display_name: `Người dùng ${n}`,
    password: over.password ?? 'mat-khau-123',
  })
  if (over.username) await env.DB.prepare('UPDATE users SET username = ? WHERE id = ?').bind(over.username, user.id).run()
  if (over.verified) await env.DB.prepare('UPDATE users SET email_verified = 1 WHERE id = ?').bind(user.id).run()
  return { ...user, username: over.username ?? null, email_verified: !!over.verified }
}

// A tiny browser: keeps cookies, never follows redirects, fills the CSRF field.
export class Browser {
  cookies = new Map<string, string>()
  ip: string

  constructor(ip?: string) {
    const r = crypto.getRandomValues(new Uint8Array(3))
    this.ip = ip ?? `10.${r[0]}.${r[1]}.${r[2]}`
  }

  private keep(res: Response) {
    for (const line of res.headers.getSetCookie()) {
      const [pair, ...attrs] = line.split(';')
      const at = pair.indexOf('=')
      const name = pair.slice(0, at).trim()
      const value = pair.slice(at + 1).trim()
      const gone = attrs.some((a) => /^\s*max-age=0\s*$/i.test(a)) || value === ''
      if (gone) this.cookies.delete(name)
      else this.cookies.set(name, value)
    }
    return res
  }

  // The CSRF cookie, whatever prefix its name carries.
  csrf(): string | undefined {
    return [...this.cookies].find(([k]) => k.endsWith('vnlf_csrf'))?.[1]
  }

  // The session cookie value, whatever prefix its name carries.
  session(): string | undefined {
    return [...this.cookies].find(([k]) => k.endsWith('vnlf_id'))?.[1]
  }

  private headers(extra: Record<string, string> = {}) {
    const cookie = [...this.cookies].map(([k, v]) => `${k}=${v}`).join('; ')
    return { 'CF-Connecting-IP': this.ip, ...(cookie ? { cookie } : {}), ...extra }
  }

  async get(path: string, headers: Record<string, string> = {}) {
    const { SELF } = await import('cloudflare:test')
    return this.keep(await SELF.fetch(new URL(path, 'https://id.test'), { headers: this.headers(headers), redirect: 'manual' }))
  }

  async post(path: string, fields: Record<string, string>, opts: { csrf?: boolean } = {}) {
    const { SELF } = await import('cloudflare:test')
    if (opts.csrf !== false && !this.csrf()) await this.get('/login')
    const body = new URLSearchParams({ ...(opts.csrf !== false ? { csrf: this.csrf() ?? '' } : {}), ...fields })
    return this.keep(
      await SELF.fetch(new URL(path, 'https://id.test'), {
        method: 'POST',
        headers: this.headers({ 'content-type': 'application/x-www-form-urlencoded' }),
        body,
        redirect: 'manual',
      }),
    )
  }
}
