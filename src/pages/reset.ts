import { type Context, Hono } from 'hono'
import type { Env } from '../env'
import { ipHash } from '../lib/crypto'
import { checkCsrf, csrfToken } from '../lib/csrf'
import { buildMail, sendEmail } from '../lib/email'
import { type Locale, pickLocale, t } from '../lib/i18n'
import { clientIp, limit } from '../lib/limits'
import { issueEmailToken, peekEmailToken, useEmailToken } from '../store/emailTokens'
import { signOutEverywhere, startSession } from '../store/sessions'
import { findById, findByLogin, markEmailVerified, setPassword } from '../store/users'
import { passwordProblem, tokenProblem } from './forms'
import { hidden, html, notice, page } from './layout'
import { field } from './login'
import { mayMail } from './register'
import { backchannelLogout } from '../oidc/backchannel'

type C = Context<{ Bindings: Env }>

function forgotForm(c: C, locale: Locale, opts: { identifier?: string; info?: string; error?: string; status?: number }) {
  return page(c, {
    locale,
    status: opts.status,
    title: t(locale, 'forgot.title'),
    body: html`<h1>${t(locale, 'forgot.title')}</h1>
<p class="lead">${t(locale, 'forgot.lead')}</p>
${opts.error ? notice('error', opts.error) : ''}${opts.info ? notice('ok', opts.info) : ''}
<form method="post" action="/forgot">${hidden('csrf', csrfToken(c))}${hidden('lang', locale)}
<label for="identifier">${t(locale, 'login.identifier')}</label>
<input type="text" id="identifier" name="identifier" value="${opts.identifier ?? ''}" autocomplete="username" autocapitalize="none" spellcheck="false" required>
<button type="submit">${t(locale, 'forgot.submit')}</button></form>
<p class="links"><a href="/login?lang=${locale}">${t(locale, 'login.title')}</a></p>`,
  })
}

function resetForm(c: C, locale: Locale, token: string, error?: string, status?: number) {
  return page(c, {
    locale,
    status,
    title: t(locale, 'reset.title'),
    body: html`<h1>${t(locale, 'reset.title')}</h1>
<p class="lead">${t(locale, 'reset.lead')}</p>
${error ? notice('error', error) : ''}
<form method="post" action="/reset">${hidden('csrf', csrfToken(c))}${hidden('token', token)}${hidden('lang', locale)}
<label for="password">${t(locale, 'reset.password')}</label>
<input type="password" id="password" name="password" autocomplete="new-password" minlength="8" required autofocus>
<button type="submit">${t(locale, 'reset.submit')}</button></form>`,
  })
}

export const reset = new Hono<{ Bindings: Env }>()

reset.get('/forgot', (c) => forgotForm(c, pickLocale(c), {}))

// Same answer whether or not the account exists.
reset.post('/forgot', async (c) => {
  const form = await c.req.parseBody()
  const locale = pickLocale(c, field(form, 'lang', 8))
  const identifier = field(form, 'identifier', 320)
  if (!checkCsrf(c, form.csrf)) return forgotForm(c, locale, { identifier, error: t(locale, 'csrf'), status: 403 })
  const ipOk = await limit(c.env, `forgot:ip:${await ipHash(clientIp(c.req), c.env.IP_HASH_SALT)}`, 20, 3600)
  const user = ipOk ? await findByLogin(c.env.DB, identifier) : null
  if (user && user.status === 'active' && (await mayMail(c.env, user.id, 'reset'))) {
    const token = await issueEmailToken(c.env.DB, user.id, 'reset')
    const link = `${c.env.ISSUER}/reset?token=${token}&lang=${locale}`
    await sendEmail(c.env, buildMail('reset', locale, user.email, { name: user.display_name, link }), 'reset')
  }
  return forgotForm(c, locale, { identifier, info: t(locale, 'forgot.sent') })
})

reset.get('/reset', async (c) => {
  const locale = pickLocale(c)
  const token = c.req.query('token') ?? ''
  const check = await peekEmailToken(c.env.DB, token, 'reset')
  if (!check.ok) return forgotForm(c, locale, { error: tokenProblem(locale, check.reason), status: 400 })
  return resetForm(c, locale, token)
})

reset.post('/reset', async (c) => {
  const form = await c.req.parseBody()
  const locale = pickLocale(c, field(form, 'lang', 8))
  const token = field(form, 'token', 200)
  const password = field(form, 'password')
  if (!checkCsrf(c, form.csrf)) return resetForm(c, locale, token, t(locale, 'csrf'), 403)
  const peek = await peekEmailToken(c.env.DB, token, 'reset')
  if (!peek.ok) return forgotForm(c, locale, { error: tokenProblem(locale, peek.reason), status: 400 })
  const user = await findById(c.env.DB, peek.row.user_id)
  if (!user || user.status !== 'active') return forgotForm(c, locale, { error: tokenProblem(locale, 'invalid'), status: 400 })
  const problem = passwordProblem(locale, password, user.email)
  if (problem) return resetForm(c, locale, token, problem, 400)
  const used = await useEmailToken(c.env.DB, token, 'reset')
  if (!used.ok) return forgotForm(c, locale, { error: tokenProblem(locale, used.reason), status: 400 })
  // Proving the mailbox makes this person the owner. Links made while nobody had proven it may belong
  // to whoever registered the address first, so they go; the owner can link again.
  if (!user.email_verified) await c.env.DB.prepare('DELETE FROM identities WHERE user_id = ?').bind(user.id).run()
  await setPassword(c.env.DB, user.id, password)
  await markEmailVerified(c.env.DB, user.id)
  await signOutEverywhere(c.env.DB, user.id)
  await backchannelLogout(c, user.id, 'password')
  await startSession(c, user.id)
  return c.redirect('/account', 302)
})
