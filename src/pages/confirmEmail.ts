import { type Context, Hono } from 'hono'
import { deleteCookie, getCookie, setCookie } from 'hono/cookie'
import type { Env } from '../env'
import { randomToken, safeEqual, sha256Hex } from '../lib/crypto'
import { checkCsrf, csrfToken } from '../lib/csrf'
import { buildMail, maskEmail, sendEmail } from '../lib/email'
import { type Locale, pickLocale, t } from '../lib/i18n'
import { issueEmailToken, peekEmailToken, useEmailToken } from '../store/emailTokens'
import { type User, clearEmailCheck, markEmailVerified } from '../store/users'
import { tokenProblem } from './forms'
import { hidden, html, notice, page } from './layout'
import { field } from './login'
import { mayMail } from './register'

type C = Context<{ Bindings: Env }>

const PENDING = 'vnlf_pending'

// A sign-in way the merge could not prove (design §2.1) worked. The person must show they also own the
// mailbox, in this same browser: a link opened elsewhere (say, by the real owner of an address someone
// else registered on VNLF Social) proves nothing.
export async function askEmailCheck(c: C, locale: Locale, user: User, subject: string, returnTo: string) {
  if (await mayMail(c.env, user.id, 'confirm')) {
    const pending = randomToken()
    const token = await issueEmailToken(c.env.DB, user.id, 'confirm', { returnTo, subject, browserHash: await sha256Hex(pending) })
    setCookie(c, PENDING, pending, { path: '/', httpOnly: true, secure: true, sameSite: 'Lax', maxAge: 24 * 3600, prefix: 'host' })
    const link = `${c.env.ISSUER}/confirm-email?token=${token}&lang=${locale}`
    await sendEmail(c.env, buildMail('confirm', locale, user.email, { name: user.display_name, link }), 'confirm')
  }
  return page(c, {
    locale,
    title: t(locale, 'confirm.title'),
    body: html`<h1>${t(locale, 'confirm.title')}</h1><p class="lead">${t(locale, 'confirm.lead', { email: maskEmail(user.email) })}</p>`,
  })
}

async function sameBrowser(c: C, browserHash: string | null): Promise<boolean> {
  const pending = getCookie(c, PENDING, 'host')
  return !!pending && !!browserHash && safeEqual(await sha256Hex(pending), browserHash)
}

export const confirmEmail = new Hono<{ Bindings: Env }>()

confirmEmail.get('/confirm-email', async (c) => {
  const locale = pickLocale(c)
  const token = c.req.query('token') ?? ''
  const check = await peekEmailToken(c.env.DB, token, 'confirm')
  const title = t(locale, 'confirm.title')
  if (!check.ok) return page(c, { locale, status: 400, title, body: html`<h1>${title}</h1>${notice('error', tokenProblem(locale, check.reason))}` })
  return page(c, {
    locale,
    title,
    body: html`<h1>${title}</h1><p class="lead">${t(locale, 'confirm.ask')}</p>
<form method="post" action="/confirm-email">${hidden('csrf', csrfToken(c))}${hidden('token', token)}${hidden('lang', locale)}
<button type="submit">${t(locale, 'confirm.button')}</button></form>`,
  })
})

confirmEmail.post('/confirm-email', async (c) => {
  const form = await c.req.parseBody()
  const locale = pickLocale(c, field(form, 'lang', 8))
  const title = t(locale, 'confirm.title')
  const fail = (text: string, status: number) => page(c, { locale, status, title, body: html`<h1>${title}</h1>${notice('error', text)}` })
  if (!checkCsrf(c, form.csrf)) return fail(t(locale, 'csrf'), 403)
  const token = field(form, 'token', 200)
  const peek = await peekEmailToken(c.env.DB, token, 'confirm')
  if (!peek.ok) return fail(tokenProblem(locale, peek.reason), 400)
  if (!(await sameBrowser(c, peek.row.browser_hash))) return fail(t(locale, 'confirm.wrong_browser'), 400)
  const used = await useEmailToken(c.env.DB, token, 'confirm')
  if (!used.ok) return fail(tokenProblem(locale, used.reason), 400)
  await markEmailVerified(c.env.DB, used.row.user_id)
  if (used.row.subject) await clearEmailCheck(c.env.DB, used.row.user_id, used.row.subject)
  deleteCookie(c, PENDING, { path: '/', secure: true, prefix: 'host' })
  const next = `/login?return_to=${encodeURIComponent(used.row.return_to ?? '/account')}&lang=${locale}`
  return page(c, {
    locale,
    title,
    body: html`<h1>${title}</h1>${notice('ok', t(locale, 'confirm.done'))}<a class="button" href="${next}">${t(locale, 'confirm.continue')}</a>`,
  })
})
