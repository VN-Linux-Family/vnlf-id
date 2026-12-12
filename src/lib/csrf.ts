import type { Context } from 'hono'
import { getCookie, setCookie } from 'hono/cookie'
import { randomToken, safeEqual } from './crypto'

const COOKIE = 'vnlf_csrf'

// Double submit: the form carries the same random value as a host-only, SameSite=Lax cookie.
export function csrfToken(c: Context): string {
  const existing = getCookie(c, COOKIE, 'host')
  if (existing && existing.length >= 32) return existing
  const token = randomToken()
  setCookie(c, COOKIE, token, { path: '/', httpOnly: true, secure: true, sameSite: 'Lax', maxAge: 60 * 60 * 24, prefix: 'host' })
  return token
}

export function checkCsrf(c: Context, formToken: unknown): boolean {
  const cookie = getCookie(c, COOKIE, 'host')
  return typeof formToken === 'string' && !!cookie && cookie.length >= 32 && safeEqual(cookie, formToken)
}
