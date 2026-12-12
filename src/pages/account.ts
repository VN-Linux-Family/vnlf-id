import { type Context, Hono } from 'hono'
import { findClient } from '../clients'
import type { Env } from '../env'
import { checkCsrf, csrfToken } from '../lib/csrf'
import { type Locale, pickLocale, t } from '../lib/i18n'
import { limit } from '../lib/limits'
import { currentUser, endSession, signOutEverywhere, startSession } from '../store/sessions'
import { normalize, setPassword, type User } from '../store/users'
import { providers } from '../upstream/oauth'
import { hidden, html, notice, page } from './layout'
import { passwordProblem } from './forms'
import { checkPassword, field } from './login'
import { sendVerifyLink } from './register'

type C = Context<{ Bindings: Env }>

async function ways(db: D1Database, userId: string) {
  const creds = await db.prepare('SELECT COUNT(*) AS n FROM credentials WHERE user_id = ?').bind(userId).first<{ n: number }>()
  const { results } = await db.prepare('SELECT provider, email FROM identities WHERE user_id = ? ORDER BY provider').bind(userId).all<{ provider: string; email: string | null }>()
  return { passwords: creds?.n ?? 0, identities: results }
}

type Section = 'name' | 'password' | 'delete'

// The forms under the details: each opens by itself; the one that just failed stays open.
function editForms(locale: Locale, token: string, user: User, passwords: number, open?: Section) {
  const o = (s: Section) => (open === s ? ' open' : '')
  const common = html`${hidden('csrf', token)}${hidden('lang', locale)}`
  return html`<details${o('name')}><summary>${t(locale, 'account.edit_name')}</summary>
<form method="post" action="/account/name">${common}
<label for="display_name">${t(locale, 'account.new_name')}</label>
<input type="text" id="display_name" name="display_name" value="${user.display_name}" autocomplete="name" maxlength="64" required>
<button type="submit">${t(locale, 'account.save_name')}</button></form></details>
${passwords
  ? html`<details${o('password')}><summary>${t(locale, 'account.edit_password')}</summary>
<form method="post" action="/account/password">${common}
<label for="current">${t(locale, 'account.current_password')}</label>
<input type="password" id="current" name="current" autocomplete="current-password" required>
<label for="password">${t(locale, 'account.new_password')}</label>
<input type="password" id="password" name="password" autocomplete="new-password" minlength="8" required>
<button type="submit">${t(locale, 'account.edit_password')}</button>
<p class="hint">${t(locale, 'account.password_hint')}</p></form></details>`
  : html`<details${o('password')}><summary>${t(locale, 'account.set_password')}</summary>
<p class="hint">${t(locale, 'account.no_password')}</p>
<a class="button plain" href="/forgot?lang=${locale}">${t(locale, 'account.no_password_link')}</a></details>`}
<details class="danger"${o('delete')}><summary>${t(locale, 'account.delete')}</summary>
<p class="hint">${t(locale, 'account.delete_lead')}</p>
<form method="post" action="/account/delete">${common}
<label for="confirm_email">${t(locale, 'account.delete_email')}</label>
<input type="email" id="confirm_email" name="email" autocomplete="off" required>
${passwords
  ? html`<label for="delete_password">${t(locale, 'account.current_password')}</label>
<input type="password" id="delete_password" name="password" autocomplete="current-password" required>`
  : ''}
<button type="submit" class="danger">${t(locale, 'account.delete_button')}</button></form></details>`
}

async function accountPage(c: C, locale: Locale, user: User, error?: string, status?: number, info?: string, open?: Section) {
  const { passwords, identities } = await ways(c.env.DB, user.id)
  const token = csrfToken(c)
  const linked = new Set(identities.map((i) => i.provider))
  const ready = providers(c.env).filter((p) => p.configured)
  return page(c, {
    locale,
    status,
    title: t(locale, 'account.title'),
    body: html`<h1>${t(locale, 'account.title')}</h1>
${error ? notice('error', error) : ''}${info ? notice('ok', info) : ''}
<dl>
<dt>${t(locale, 'account.name')}</dt><dd>${user.display_name}</dd>
${user.username ? html`<dt>${t(locale, 'account.username')}</dt><dd>${user.username}</dd>` : ''}
<dt>${t(locale, 'account.email')}</dt><dd>${user.email} (${t(locale, user.email_verified ? 'account.verified' : 'account.unverified')})
${user.email_verified ? '' : html`<form method="post" action="/account/resend-verify">${hidden('csrf', token)}${hidden('lang', locale)}<button type="submit" class="plain small">${t(locale, 'account.resend')}</button></form>`}</dd>
<dt>${t(locale, 'account.ways')}</dt>
${passwords ? html`<dd>${t(locale, 'account.password')}</dd>` : ''}
${identities.map((i) => {
  const label = ready.find((p) => p.key === i.provider)?.label ?? i.provider
  return html`<dd><form method="post" action="/account/unlink" class="inline">${hidden('csrf', token)}${hidden('provider', i.provider)}${hidden('lang', locale)}${label}${i.email ? ` (${i.email})` : ''} <button type="submit" class="plain small">${t(locale, 'account.unlink')}</button></form></dd>`
})}
</dl>
<div class="alt">${ready
  .filter((p) => !linked.has(p.key))
  .map((p) => html`<a class="button plain" href="/login/${p.key}?link=1&amp;lang=${locale}">${t(locale, 'account.link', { provider: p.label })}</a>`)}
<a class="button plain" href="/logout">${t(locale, 'account.signout')}</a></div>
<form method="post" action="/account/signout-all" class="after">${hidden('csrf', token)}${hidden('lang', locale)}<button type="submit" class="plain small">${t(locale, 'account.signout_all')}</button></form>
<div class="edits">${editForms(locale, token, user, passwords, open)}</div>`,
  })
}

export const account = new Hono<{ Bindings: Env }>()

account.get('/account', async (c) => {
  const me = await currentUser(c)
  if (!me) return c.redirect(`/login?return_to=${encodeURIComponent('/account')}`, 302)
  return accountPage(c, pickLocale(c), me.user)
})

account.post('/account/resend-verify', async (c) => {
  const me = await currentUser(c)
  if (!me) return c.redirect(`/login?return_to=${encodeURIComponent('/account')}`, 302)
  const form = await c.req.parseBody()
  const locale = pickLocale(c, field(form, 'lang', 8))
  if (!checkCsrf(c, form.csrf)) return accountPage(c, locale, me.user, t(locale, 'csrf'), 403)
  if (!me.user.email_verified) await sendVerifyLink(c, locale, me.user)
  return accountPage(c, locale, me.user, undefined, 200, t(locale, 'account.resent', { email: me.user.email }))
})

// The form, the session and the CSRF check every account edit starts with.
async function editRequest(c: C) {
  const me = await currentUser(c)
  if (!me) return { done: c.redirect(`/login?return_to=${encodeURIComponent('/account')}`, 302) }
  const form = await c.req.parseBody()
  const locale = pickLocale(c, field(form, 'lang', 8))
  if (!checkCsrf(c, form.csrf)) return { done: await accountPage(c, locale, me.user, t(locale, 'csrf'), 403) }
  return { me, form, locale }
}

// Password checks from a signed-in page are limited per account, like sign-in, so a stolen session
// cannot guess the password behind it.
async function passwordRight(c: C, user: User, password: string): Promise<'ok' | 'wrong' | 'limited' | 'unreachable'> {
  if (!(await limit(c.env, `pwcheck:user:${user.id}`, 10, 900))) return 'limited'
  const result = await checkPassword(c.env, user.email, password)
  if (result.ok) return result.user.id === user.id ? 'ok' : 'wrong'
  return result.reason
}

function passwordError(c: C, locale: Locale, user: User, outcome: 'wrong' | 'limited' | 'unreachable', open: Section) {
  if (outcome === 'limited') return accountPage(c, locale, user, t(locale, 'login.limited'), 429, undefined, open)
  if (outcome === 'unreachable') return accountPage(c, locale, user, t(locale, 'login.legacy_down'), 503, undefined, open)
  return accountPage(c, locale, user, t(locale, 'account.wrong_current'), 400, undefined, open)
}

account.post('/account/name', async (c) => {
  const r = await editRequest(c)
  if ('done' in r) return r.done
  const name = field(r.form, 'display_name', 200).trim()
  if (!name || [...name].length > 64) return accountPage(c, r.locale, r.me.user, t(r.locale, 'register.bad_name'), 400, undefined, 'name')
  await c.env.DB.prepare("UPDATE users SET display_name = ?, updated_at = datetime('now') WHERE id = ?").bind(name, r.me.user.id).run()
  return c.redirect('/account', 302)
})

account.post('/account/password', async (c) => {
  const r = await editRequest(c)
  if ('done' in r) return r.done
  const { me, form, locale } = r
  if (!(await ways(c.env.DB, me.user.id)).passwords) return accountPage(c, locale, me.user, t(locale, 'account.no_password'), 400, undefined, 'password')
  const password = field(form, 'password')
  const problem = passwordProblem(locale, password, me.user.email)
  if (problem) return accountPage(c, locale, me.user, problem, 400, undefined, 'password')
  const outcome = await passwordRight(c, me.user, field(form, 'current'))
  if (outcome !== 'ok') return passwordError(c, locale, me.user, outcome, 'password')
  await setPassword(c.env.DB, me.user.id, password)
  // Every other browser and App Center goes; this browser gets a fresh session.
  await signOutEverywhere(c.env.DB, me.user.id)
  await startSession(c, me.user.id)
  return accountPage(c, locale, me.user, undefined, 200, t(locale, 'account.password_changed'))
})

account.post('/account/delete', async (c) => {
  const r = await editRequest(c)
  if ('done' in r) return r.done
  const { me, form, locale } = r
  if (normalize(field(form, 'email', 320)) !== normalize(me.user.email)) {
    return accountPage(c, locale, me.user, t(locale, 'account.delete_wrong_email'), 400, undefined, 'delete')
  }
  if ((await ways(c.env.DB, me.user.id)).passwords) {
    const outcome = await passwordRight(c, me.user, field(form, 'password'))
    if (outcome !== 'ok') return passwordError(c, locale, me.user, outcome, 'delete')
  }
  // Sessions, refresh tokens, codes, passwords, links and old ids go with the row (ON DELETE CASCADE).
  await c.env.DB.prepare('DELETE FROM users WHERE id = ?').bind(me.user.id).run()
  await endSession(c)
  return page(c, {
    locale,
    title: t(locale, 'account.deleted_title'),
    body: html`<h1>${t(locale, 'account.deleted_title')}</h1>
<p class="lead">${t(locale, 'account.deleted_lead')}</p>`,
  })
})

account.post('/account/signout-all', async (c) => {
  const me = await currentUser(c)
  if (!me) return c.redirect(`/login?return_to=${encodeURIComponent('/account')}`, 302)
  const form = await c.req.parseBody()
  const locale = pickLocale(c, field(form, 'lang', 8))
  if (!checkCsrf(c, form.csrf)) return accountPage(c, locale, me.user, t(locale, 'csrf'), 403)
  await signOutEverywhere(c.env.DB, me.user.id)
  await endSession(c)
  return signedOut(c, locale)
})

account.post('/account/unlink', async (c) => {
  const me = await currentUser(c)
  if (!me) return c.redirect(`/login?return_to=${encodeURIComponent('/account')}`, 302)
  const form = await c.req.parseBody()
  const locale = pickLocale(c, field(form, 'lang', 8))
  if (!checkCsrf(c, form.csrf)) return accountPage(c, locale, me.user, t(locale, 'csrf'), 403)
  const provider = field(form, 'provider', 20)
  const { passwords, identities } = await ways(c.env.DB, me.user.id)
  if (!identities.some((i) => i.provider === provider)) return c.redirect('/account', 302)
  if (passwords + identities.length <= 1) return accountPage(c, locale, me.user, t(locale, 'account.last_way'), 400)
  await c.env.DB.prepare('DELETE FROM identities WHERE user_id = ? AND provider = ?').bind(me.user.id, provider).run()
  return c.redirect('/account', 302)
})

account.get('/logout', async (c) => {
  await endSession(c)
  // OIDC RP-initiated logout: back to the client only at a URI registered for it.
  const client = findClient(c.env, c.req.query('client_id'))
  const back = c.req.query('post_logout_redirect_uri')
  if (client && back && client.postLogout.includes(back)) {
    const url = new URL(back)
    const state = c.req.query('state')
    if (state) url.searchParams.set('state', state)
    return c.redirect(url.toString(), 302)
  }
  return signedOut(c, pickLocale(c))
})

function signedOut(c: C, locale: Locale) {
  return page(c, {
    locale,
    title: t(locale, 'signedout.title'),
    body: html`<h1>${t(locale, 'signedout.title')}</h1>
<p class="lead">${t(locale, 'signedout.lead')}</p>
<a class="button" href="/login">${t(locale, 'signedout.again')}</a>`,
  })
}
