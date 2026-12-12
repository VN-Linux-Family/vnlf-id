import type { Env } from './env'

export type Client = {
  id: string
  kind: 'public' | 'confidential'
  redirects: string[]
  loopback: boolean
  localhost?: boolean
  postLogout: string[]
}

// Design §3.2. Clients live in code: adding one is a reviewed change, not a database row.
export function clients(env: Pick<Env, 'DEV_CLIENTS'>): Client[] {
  const list: Client[] = [
    {
      id: 'apps-site',
      kind: 'confidential',
      redirects: ['https://apps-api.vietnamlinuxfamily.net/api/auth/vnlf/callback'],
      loopback: false,
      postLogout: ['https://apps.vietnamlinuxfamily.net/'],
    },
    { id: 'caramos-app-center', kind: 'public', redirects: [], loopback: true, postLogout: [] },
    {
      id: 'vnlf-social',
      kind: 'confidential',
      redirects: ['https://vietnamlinuxfamily.net/api/v1/auth/vnlf/callback'],
      loopback: false,
      postLogout: ['https://vietnamlinuxfamily.net/'],
    },
  ]
  if (env.DEV_CLIENTS === '1') {
    list.push({ id: 'dev', kind: 'confidential', redirects: [], loopback: true, localhost: true, postLogout: ['http://127.0.0.1:8788/'] })
  }
  return list
}

export function findClient(env: Pick<Env, 'DEV_CLIENTS'>, id: string | undefined): Client | null {
  return clients(env).find((c) => c.id === id) ?? null
}

// RFC 8252 loopback: http, 127.0.0.1 (localhost only for the dev client), any port 1024-65535,
// path /callback, nothing else. The string must already be in normal form, so what the browser
// opens is exactly what was checked.
export function redirectAllowed(client: Client, uri: string | undefined): boolean {
  if (!uri) return false
  if (client.redirects.includes(uri)) return true
  if (!client.loopback) return false
  let url: URL
  try {
    url = new URL(uri)
  } catch {
    return false
  }
  const hostOk = url.hostname === '127.0.0.1' || (client.localhost === true && url.hostname === 'localhost')
  const port = Number(url.port)
  return (
    url.href === uri &&
    url.protocol === 'http:' &&
    hostOk &&
    !url.username &&
    !url.password &&
    url.port !== '' &&
    port >= 1024 &&
    port <= 65535 &&
    url.pathname === '/callback' &&
    !url.search &&
    !url.hash
  )
}

export function formActionSources(env: Pick<Env, 'DEV_CLIENTS'>): string[] {
  const origins = new Set<string>()
  for (const c of clients(env)) {
    for (const r of c.redirects) origins.add(new URL(r).origin)
    if (c.loopback) origins.add('http://127.0.0.1:*')
    if (c.localhost) origins.add('http://localhost:*')
  }
  return [...origins]
}

export function clientSecret(env: Pick<Env, 'CLIENT_SECRETS'>, id: string): string | null {
  try {
    const secrets = JSON.parse(env.CLIENT_SECRETS || '{}') as Record<string, string>
    return typeof secrets[id] === 'string' && secrets[id] ? secrets[id] : null
  } catch {
    return null
  }
}
