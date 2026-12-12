import type { Env } from './env'

export type Client = {
  id: string
  kind: 'public' | 'confidential'
  redirects: string[]
  loopback: boolean
  localhost?: boolean
  // Loopback paths besides /callback (the dev client stands in for the apps API on a laptop).
  loopbackPaths?: string[]
  postLogout: string[]
  // The service whose old user id this client gets as legacy_id (design §2.1: each service finds
  // its own row). App Center talks to the apps API, so it gets the apps id.
  legacySource?: 'apps' | 'vnlf'
  // May trade a password for tokens itself (OAuth password grant): only the App Center, whose own window asks
  // for it (owner, 2026-12-12). Google and Discord still go through the browser.
  passwordGrant?: boolean
  // OpenID Connect Back-Channel Logout: told when a password changes, the account goes or it signs out everywhere.
  backchannelLogout?: string
  // What the sign-in page calls the app ("Đăng nhập để tiếp tục vào …").
  name: { vi: string; en: string }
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
      legacySource: 'apps',
      name: { vi: 'trang ứng dụng VNLF', en: 'the VNLF apps site' },
    },
    {
      id: 'caramos-app-center',
      kind: 'public',
      redirects: [],
      loopback: true,
      passwordGrant: true,
      postLogout: [],
      legacySource: 'apps',
      name: { vi: 'App Center trên CaramOS', en: 'the App Center on CaramOS' },
    },
    {
      id: 'vnlf-social',
      kind: 'confidential',
      redirects: ['https://vietnamlinuxfamily.net/api/v1/auth/vnlf/callback'],
      loopback: false,
      postLogout: ['https://vietnamlinuxfamily.net/'],
      legacySource: 'vnlf',
      // Its app (Flutter) keeps a password box; the VNLF Social server sends the password on (owner, 2026-12-12).
      passwordGrant: true,
      backchannelLogout: 'https://vietnamlinuxfamily.net/api/v1/auth/vnlf/backchannel-logout',
      name: { vi: 'cộng đồng VNLF', en: 'the VNLF community' },
    },
  ]
  if (env.DEV_CLIENTS === '1') {
    list.push({
      id: 'dev',
      kind: 'confidential',
      redirects: [],
      loopback: true,
      localhost: true,
      loopbackPaths: ['/api/auth/vnlf/callback'],
      name: { vi: 'bản thử trên máy', en: 'a local test' },
      postLogout: ['http://127.0.0.1:8788/'],
      legacySource: 'apps',
    })
  }
  return list
}

// The app a sign-in will continue to, when return_to is an /authorize request of a known client.
export function appNameFor(env: Pick<Env, 'DEV_CLIENTS'>, returnTo: string, locale: 'vi' | 'en'): string | null {
  if (!returnTo.startsWith('/authorize?')) return null
  const id = new URLSearchParams(returnTo.slice('/authorize?'.length)).get('client_id') ?? undefined
  return findClient(env, id)?.name[locale] ?? null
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
    (url.pathname === '/callback' || (client.loopbackPaths ?? []).includes(url.pathname)) &&
    !url.search &&
    !url.hash
  )
}

export function formActionSources(env: Pick<Env, 'DEV_CLIENTS'>): string[] {
  const origins = new Set<string>()
  for (const c of clients(env)) {
    for (const r of c.redirects) origins.add(new URL(r).origin)
    // A confidential client's callback sends the person on to its own site (the post-logout origin), and
    // browsers check every hop of a form's redirects against form-action.
    for (const r of c.postLogout) origins.add(new URL(r).origin)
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
