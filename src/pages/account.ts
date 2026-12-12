import { type Context, Hono } from 'hono'
import { findClient } from '../clients'
import type { Env } from '../env'
import { checkCsrf, csrfToken } from '../lib/csrf'
import { type Locale, pickLocale, t } from '../lib/i18n'
import { currentUser, endSession, signOutEverywhere } from '../store/sessions'
import type { User } from '../store/users'
import { providers } from '../upstream/oauth'
import { hidden, html, notice, page } from './layout'
import { field } from './login'
import { sendVerifyLink } from './register'

type C = Context<{ Bindings: Env }>

async function ways(db: D1Database, userId: string) {
  const creds = await db.prepare('SELECT COUNT(*) AS n FROM credentials WHERE user_id = ?').bind(userId).first<{ n: number }>()
  const { results } = await db.prepare('SELECT provider, email FROM identities WHERE user_id = ? ORDER BY provider').bind(userId).all<{ provider: string; email: string | null }>()
  return { passwords: creds?.n ?? 0, identities: results }
}

async function accountPage(c: C, locale: Locale, user: User, error?: string, status?: number, info?: string) {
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
<form method="post" action="/account/signout-all" class="after">${hidden('csrf', token)}${hidden('lang', locale)}<button type="submit" class="plain small">${t(locale, 'account.signout_all')}</button></form>`,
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
