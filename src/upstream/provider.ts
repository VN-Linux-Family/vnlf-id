export type Profile = { id: string; email: string | null; emailVerified: boolean; name: string }

export type Provider = {
  key: 'google' | 'discord'
  label: string
  configured: boolean
  authorizeUrl(p: { redirectUri: string; state: string; challenge: string }): Promise<string>
  exchange(p: { code: string; verifier: string; redirectUri: string }): Promise<Profile>
}

export async function postForm(url: string, fields: Record<string, string>): Promise<Record<string, unknown>> {
  const res = await fetch(url, {
    method: 'POST',
    headers: { 'content-type': 'application/x-www-form-urlencoded', accept: 'application/json' },
    body: new URLSearchParams(fields),
    signal: AbortSignal.timeout(8000),
  })
  if (!res.ok) throw new Error(`token endpoint answered ${res.status}`)
  return (await res.json()) as Record<string, unknown>
}

export async function getJson(url: string, accessToken: string): Promise<Record<string, unknown>> {
  const res = await fetch(url, { headers: { authorization: `Bearer ${accessToken}`, accept: 'application/json' }, signal: AbortSignal.timeout(8000) })
  if (!res.ok) throw new Error(`profile endpoint answered ${res.status}`)
  return (await res.json()) as Record<string, unknown>
}
