import type { Env } from '../env'

// Counters in D1. Each attempt is counted with one atomic upsert that returns the new count, so a burst
// of parallel requests sees 1, 2, 3, … and cannot slip past a limit. A window starts at the first hit.

const now = () => Math.floor(Date.now() / 1000)

// Counts one attempt and returns the count inside the current window.
export async function bump(env: Pick<Env, 'DB'>, key: string, windowSeconds: number): Promise<number> {
  const t = now()
  const row = await env.DB.prepare(
    `INSERT INTO limits (key, n, reset_at) VALUES (?1, 1, ?2 + ?3)
     ON CONFLICT (key) DO UPDATE SET
       n = CASE WHEN limits.reset_at <= ?2 THEN 1 ELSE limits.n + 1 END,
       reset_at = CASE WHEN limits.reset_at <= ?2 THEN ?2 + ?3 ELSE limits.reset_at END
     RETURNING n`,
  )
    .bind(key, t, Math.max(60, windowSeconds))
    .first<{ n: number }>()
  return row?.n ?? 1
}

// Takes back one attempt (a right password must not count as a failure).
export async function undo(env: Pick<Env, 'DB'>, key: string): Promise<void> {
  await env.DB.prepare('UPDATE limits SET n = n - 1 WHERE key = ? AND n > 0').bind(key).run()
}

// True when the count already reached max; does not count.
export async function isLimited(env: Pick<Env, 'DB'>, key: string, max: number): Promise<boolean> {
  const row = await env.DB.prepare('SELECT n FROM limits WHERE key = ? AND reset_at > ?').bind(key, now()).first<{ n: number }>()
  return (row?.n ?? 0) >= max
}

// Counts this attempt; true while the attempt is within the limit.
export async function limit(env: Pick<Env, 'DB'>, key: string, max: number, windowSeconds: number): Promise<boolean> {
  return (await bump(env, key, windowSeconds)) <= max
}

export function clientIp(req: Request | { header(name: string): string | undefined }): string {
  const value = req instanceof Request ? req.headers.get('CF-Connecting-IP') : req.header('CF-Connecting-IP')
  return value?.trim() || 'unknown'
}
