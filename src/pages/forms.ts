import type { Locale } from '../lib/i18n'
import { t } from '../lib/i18n'
import { normalize } from '../store/users'

export function passwordProblem(locale: Locale, password: string, email: string): string | null {
  if ([...password].length < 8) return t(locale, 'password.short')
  if (normalize(password) === normalize(email)) return t(locale, 'password.same')
  return null
}

export function emailLooksRight(email: string): boolean {
  const e = normalize(email)
  return e.length <= 254 && /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(e)
}

export function tokenProblem(locale: Locale, reason: 'used' | 'expired' | 'invalid'): string {
  return t(locale, `token.${reason}`)
}
