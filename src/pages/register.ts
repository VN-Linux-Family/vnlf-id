import { type Context, Hono } from 'hono'
import type { Env } from '../env'
import { ipHash } from '../lib/crypto'
import { checkCsrf, csrfToken } from '../lib/csrf'
import { buildMail, sendEmail } from '../lib/email'
import { type Locale, pickLocale, t } from '../lib/i18n'
import { bump, clientIp, isLimited, limit } from '../lib/limits'
import { issueEmailToken } from '../store/emailTokens'
import { startSession } from '../store/sessions'
import { EmailTaken, type User, createUser } from '../store/users'
import { emailLooksRight, passwordProblem } from './forms'
import { hidden, html, notice, page } from './layout'
import { field, safeReturnTo, leadFor } from './login'

type C = Context<{ Bindings: Env }>

export const MAIL_GAP = 5 * 60

// One email per account and purpose every 5 minutes; true when this one may go.
export async function mayMail(env: Env, userId: string, purpose: string): Promise<boolean> {
  return limit(env, `mail:${userId}:${purpose}`, 1, MAIL_GAP)
}

// True when the email went (false: one went in the last 5 minutes).
export async function sendVerifyLink(c: C, locale: Locale, user: User): Promise<boolean> {
  if (!(await mayMail(c.env, user.id, 'verify'))) return false
  const token = await issueEmailToken(c.env.DB, user.id, 'verify')
  const link = `${c.env.ISSUER}/verify?token=${token}&lang=${locale}`
  await sendEmail(c.env, buildMail('verify', locale, user.email, { name: user.display_name, link }), 'verify')
  return true
}

function registerForm(c: C, locale: Locale, opts: { returnTo: string; email?: string; name?: string; error?: string; status?: number }) {
  return page(c, {
    locale,
    status: opts.status,
    title: t(locale, 'register.title'),
    body: html`<h1>${t(locale, 'register.title')}</h1>
<p class="lead">${leadFor(c, locale, opts.returnTo, 'register')}</p>
${opts.error ? notice('error', opts.error) : ''}
<form method="post" action="/register">
${hidden('csrf', csrfToken(c))}${hidden('return_to', opts.returnTo)}${hidden('lang', locale)}
<label for="email">${t(locale, 'register.email')}</label>
<input type="email" id="email" name="email" value="${opts.email ?? ''}" autocomplete="email" autocapitalize="none" spellcheck="false" required>
<label for="display_name">${t(locale, 'register.name')}</label>
<input type="text" id="display_name" name="display_name" value="${opts.name ?? ''}" autocomplete="name" maxlength="64" required>
<label for="password">${t(locale, 'register.password')}</label>
<input type="password" id="password" name="password" autocomplete="new-password" minlength="8" required>
<button type="submit">${t(locale, 'register.submit')}</button>
</form>
<p class="links"><a href="/login?return_to=${encodeURIComponent(opts.returnTo)}&amp;lang=${locale}">${t(locale, 'register.have')}</a></p>`,
  })
}

export const register = new Hono<{ Bindings: Env }>()

register.get('/register', (c) =>
  registerForm(c, pickLocale(c), { returnTo: safeReturnTo(c.req.query('return_to')) }),
)

register.post('/register', async (c) => {
  const form = await c.req.parseBody()
  const locale = pickLocale(c, field(form, 'lang', 8))
  const returnTo = safeReturnTo(field(form, 'return_to', 4096))
  const email = field(form, 'email', 320)
  const name = field(form, 'display_name', 200).trim()
  const password = field(form, 'password')
  const again = (error: string, status: number) => registerForm(c, locale, { returnTo, email, name, error, status })

  if (!checkCsrf(c, form.csrf)) return again(t(locale, 'csrf'), 403)
  if (!emailLooksRight(email)) return again(t(locale, 'register.bad_email'), 400)
  if (!name || [...name].length > 64) return again(t(locale, 'register.bad_name'), 400)
  const problem = passwordProblem(locale, password, email)
  if (problem) return again(problem, 400)

  const ipKey = `register:ip:${await ipHash(clientIp(c.req), c.env.IP_HASH_SALT)}`
  if (await isLimited(c.env, ipKey, 5)) return again(t(locale, 'register.limited'), 429)

  let user: User
  try {
    user = await createUser(c.env.DB, { email, display_name: name, password })
  } catch (err) {
    if (err instanceof EmailTaken) return again(t(locale, 'register.taken'), 409)
    throw err
  }
  await bump(c.env, ipKey, 3600)
  await sendVerifyLink(c, locale, user)
  await startSession(c, user.id)
  return c.redirect(returnTo, 302)
})
