import { Hono } from 'hono'
import type { Env } from '../env'
import { checkCsrf, csrfToken } from '../lib/csrf'
import { pickLocale, t } from '../lib/i18n'
import { peekEmailToken, useEmailToken } from '../store/emailTokens'
import { findById, markEmailVerified } from '../store/users'
import { tokenProblem } from './forms'
import { hidden, html, notice, page } from './layout'
import { field } from './login'

export const verify = new Hono<{ Bindings: Env }>()

// GET only shows a button: mail scanners open links, and must not use them up.
verify.get('/verify', async (c) => {
  const locale = pickLocale(c, c.req.query('lang'))
  const token = c.req.query('token') ?? ''
  const check = await peekEmailToken(c.env.DB, token, 'verify')
  if (!check.ok) {
    return page(c, { locale, status: 400, title: t(locale, 'verify.title'), body: html`<h1>${t(locale, 'verify.title')}</h1>${notice('error', tokenProblem(locale, check.reason))}` })
  }
  const user = await findById(c.env.DB, check.row.user_id)
  return page(c, {
    locale,
    title: t(locale, 'verify.title'),
    body: html`<h1>${t(locale, 'verify.title')}</h1>
<p class="lead">${t(locale, 'verify.lead', { email: user?.email ?? '' })}</p>
<form method="post" action="/verify">${hidden('csrf', csrfToken(c))}${hidden('token', token)}${hidden('lang', locale)}
<button type="submit">${t(locale, 'verify.button')}</button></form>`,
  })
})

verify.post('/verify', async (c) => {
  const form = await c.req.parseBody()
  const locale = pickLocale(c, field(form, 'lang', 8))
  const fail = (text: string, status: number) =>
    page(c, { locale, status, title: t(locale, 'verify.title'), body: html`<h1>${t(locale, 'verify.title')}</h1>${notice('error', text)}` })
  if (!checkCsrf(c, form.csrf)) return fail(t(locale, 'csrf'), 403)
  const check = await useEmailToken(c.env.DB, field(form, 'token', 200), 'verify')
  if (!check.ok) return fail(tokenProblem(locale, check.reason), 400)
  await markEmailVerified(c.env.DB, check.row.user_id)
  return page(c, {
    locale,
    title: t(locale, 'verify.title'),
    body: html`<h1>${t(locale, 'verify.title')}</h1>${notice('ok', t(locale, 'verify.done'))}
<a class="button" href="/account">${t(locale, 'verify.continue')}</a>`,
  })
})
