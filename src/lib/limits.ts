import type { Env } from '../env'

// Counters in KV with a TTL. KV is eventually consistent, so a burst can slip a few tries past a limit;
// that is fine for slowing down guessing.

async function count(env: Env, key: string): Promise<number> {
  return Number((await env.LIMITS.get(`limit:${key}`)) ?? '0')
}

export async function isLimited(env: Env, key: string, max: number): Promise<boolean> {
  return (await count(env, key)) >= max
}

export async function bump(env: Env, key: string, windowSeconds: number): Promise<void> {
  const n = await count(env, key)
  await env.LIMITS.put(`limit:${key}`, String(n + 1), { expirationTtl: Math.max(60, windowSeconds) })
}

// Counts this attempt; true while the attempt is within the limit.
export async function limit(env: Env, key: string, max: number, windowSeconds: number): Promise<boolean> {
  if (await isLimited(env, key, max)) return false
  await bump(env, key, windowSeconds)
  return true
}

export function clientIp(req: Request | { header(name: string): string | undefined }): string {
  const value = req instanceof Request ? req.headers.get('CF-Connecting-IP') : req.header('CF-Connecting-IP')
  return value?.trim() || 'unknown'
}
