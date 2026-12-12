import { appNameFor } from '../clients'
import { type Context, Hono } from 'hono'
import type { Env } from '../env'
import { hashPassword, ipHash, sha256Hex, verifyPbkdf2 } from '../lib/crypto'
import { checkCsrf, csrfToken } from '../lib/csrf'
import { checkLegacyPassword, moveLegacyPassword, vnlfLegacyId } from '../legacy'
import { type Locale, pickLocale, t } from '../lib/i18n'
import { bump, clientIp, undo } from '../lib/limits'
import { startSession } from '../store/sessions'
import { providers } from '../upstream/oauth'
import { askEmailCheck } from './confirmEmail'
import { type Credential, type User, credentialsOf, findByLogin, normalize } from '../store/users'
import { hidden, html, notice, page } from './layout'

type C = Context<{ Bindings: Env }>

export const MAX_FAILURES = 10
export const FAILURE_WINDOW = 15 * 60
const DUMMY_SALT = '00000000000000000000000000000000'

// Only a path on this site; anything else (another origin, //host, /\host) goes to the account page.
export function safeReturnTo(value: unknown): string {
  if (typeof value !== 'string' || !value.startsWith('/') || value.startsWith('//') || value.startsWith('/\\')) return '/account'
  if (/[\u0000-\u001f\u007f]/.test(value)) return '/account'
  try {
    const base = 'https://return-to.invalid'
    const url = new URL(value, base)
    return url.origin === base ? url.pathname + url.search : '/account'
  } catch {
    return '/account'
  }
}

export function field(form: Record<string, unknown>, name: string, max = 1024): string {
  const v = form[name]
  return typeof v === 'string' ? v.slice(0, max) : ''
}

export type PasswordCheck =
  | { ok: true; user: User; credential: Credential }
  | { ok: false; reason: 'wrong' | 'unreachable' }

// Checks a password against every credential the account has. Unknown accounts cost the same time.
export async function checkPassword(env: Env, identifier: string, password: string): Promise<PasswordCheck> {
  const user = await findByLogin(env.DB, identifier)
  if (!user || user.status !== 'active' || !password) {
    await hashPassword(password, DUMMY_SALT)
    return { ok: false, reason: 'wrong' }
  }
  const credentials = await credentialsOf(env.DB, user.id)
  for (const credential of credentials) {
    if (credential.kind === 'pbkdf2' && (await verifyPbkdf2(password, credential.hash, credential.salt))) {
      return { ok: true, user, credential }
    }
  }
  const legacy = credentials.find((c) => c.kind === 'argon2id_legacy')
  const legacyId = legacy ? await vnlfLegacyId(env.DB, user.id) : null
  if (legacy && legacyId) {
    const answer = await checkLegacyPassword(env, legacyId, password)
    if (answer === 'ok') {
      await moveLegacyPassword(env.DB, user.id, password)
      return { ok: true, user, credential: { ...legacy, kind: 'pbkdf2' } }
    }
    if (answer === 'unreachable') return { ok: false, reason: 'unreachable' }
  }
  return { ok: false, reason: 'wrong' }
}

// The two counters every password try bumps, on the web form and in the App Center alike: one for the
// account, one for the address it comes from.
export async function failureKeys(c: C, identifier: string): Promise<[string, string]> {
  return [`fail:acct:${await sha256Hex(normalize(identifier))}`, `fail:ip:${await ipHash(clientIp(c.req), c.env.IP_HASH_SALT)}`]
}

// Counted before the check, so parallel guesses are cut off at the limit (and never reach VNLF Social's
// argon2id); a right password takes its count back with forgiveTries.
export async function countTry(c: C, keys: [string, string]): Promise<boolean> {
  const tries = Math.max(await bump(c.env, keys[0], FAILURE_WINDOW), await bump(c.env, keys[1], FAILURE_WINDOW))
  return tries <= MAX_FAILURES
}

export async function forgiveTries(c: C, keys: [string, string]) {
  await undo(c.env, keys[0])
  await undo(c.env, keys[1])
}

function alternatives(c: C, locale: Locale, rt: string) {
  const ready = providers(c.env).filter((p) => p.configured)
  if (!ready.length) return ''
  return html`<p class="or"><span>${t(locale, 'login.or')}</span></p><div class="alt">${ready.map(
    (p) =>
      html`<a class="button plain provider" href="/login/${p.key}?return_to=${rt}&amp;lang=${locale}"><img src="/icons/${p.key}.svg" alt="" width="20" height="20">${t(locale, 'up.with', { provider: p.label })}</a>`,
  )}</div>`
}

// The lead line: names the app when the sign-in continues to one.
export function leadFor(c: C, locale: Locale, returnTo: string, form: 'login' | 'register'): string {
  const app = appNameFor(c.env, returnTo, locale)
  return app ? t(locale, `${form}.lead_for`, { app }) : t(locale, `${form}.lead`)
}

export function loginForm(c: C, locale: Locale, opts: { returnTo: string; identifier?: string; error?: string; info?: string; status?: number }) {
  const token = csrfToken(c)
  const rt = encodeURIComponent(opts.returnTo)
  return page(c, {
    locale,
    status: opts.status,
    title: t(locale, 'login.title'),
    body: html`<h1>${t(locale, 'login.title')}</h1>
<p class="lead">${leadFor(c, locale, opts.returnTo, 'login')}</p>
${opts.error ? notice('error', opts.error) : ''}${opts.info ? notice('ok', opts.info) : ''}
<form method="post" action="/login">
${hidden('csrf', token)}${hidden('return_to', opts.returnTo)}${hidden('lang', locale)}
<label for="identifier">${t(locale, 'login.identifier')}</label>
<input type="text" id="identifier" name="identifier" value="${opts.identifier ?? ''}" autocomplete="username" autocapitalize="none" spellcheck="false" required autofocus>
<label for="password">${t(locale, 'login.password')}</label>
<input type="password" id="password" name="password" autocomplete="current-password" required>
<button type="submit">${t(locale, 'login.submit')}</button>
</form>
${alternatives(c, locale, rt)}
<p class="links"><a href="/forgot?lang=${locale}">${t(locale, 'login.forgot')}</a><a href="/register?return_to=${rt}&amp;lang=${locale}">${t(locale, 'login.register')}</a></p>`,
  })
}

export const login = new Hono<{ Bindings: Env }>()

login.get('/login', (c) => {
  const locale = pickLocale(c)
  return loginForm(c, locale, { returnTo: safeReturnTo(c.req.query('return_to')) })
})

login.post('/login', async (c) => {
  const form = await c.req.parseBody()
  const locale = pickLocale(c, field(form, 'lang', 8))
  const returnTo = safeReturnTo(field(form, 'return_to', 4096))
  const identifier = field(form, 'identifier', 320)
  if (!checkCsrf(c, form.csrf)) return loginForm(c, locale, { returnTo, identifier, error: t(locale, 'csrf'), status: 403 })

  const keys = await failureKeys(c, identifier)
  if (!(await countTry(c, keys))) {
    return loginForm(c, locale, { returnTo, identifier, error: t(locale, 'login.limited'), status: 429 })
  }

  const result = await checkPassword(c.env, identifier, field(form, 'password'))
  if (!result.ok) {
    if (result.reason === 'unreachable') {
      return loginForm(c, locale, { returnTo, identifier, error: t(locale, 'login.legacy_down'), status: 503 })
    }
    return loginForm(c, locale, { returnTo, identifier, error: t(locale, 'login.wrong'), status: 401 })
  }
  await forgiveTries(c, keys)
  if (result.credential.needs_email_check) {
    return askEmailCheck(c, locale, result.user, `credential:${result.credential.source}`, returnTo)
  }
  await startSession(c, result.user.id)
  return c.redirect(returnTo, 302)
})
