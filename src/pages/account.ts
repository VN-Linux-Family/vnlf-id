import { type Context, Hono } from 'hono'
import { findClient } from '../clients'
import { backchannelLogout } from '../oidc/backchannel'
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

// One settings row: a title, a line under it, and what can be done on the right.
function rowText(title: string, sub: string) {
  return html`<span class="text"><span class="title">${title}</span><span class="sub">${sub}</span></span>`
}

async function accountPage(c: C, locale: Locale, user: User, error?: string, status?: number, info?: string, open?: Section) {
  const { passwords, identities } = await ways(c.env.DB, user.id)
  const token = csrfToken(c)
  const l = locale
  const o = (s: Section) => (open === s ? ' open' : '')
  const common = html`${hidden('csrf', token)}${hidden('lang', l)}`
  const ready = providers(c.env).filter((p) => p.configured)
  // Every provider that can be linked, and any linked one even if it is switched off now.
  const shown: { key: string; label: string }[] = ready.map((p) => ({ key: p.key, label: p.label }))
  for (const i of identities) if (!shown.some((p) => p.key === i.provider)) shown.push({ key: i.provider, label: i.provider })
  const initial = ([...user.display_name.trim()][0] ?? '?').toUpperCase()

  const nameRow = html`<details class="row"${o('name')}><summary>${rowText(t(l, 'account.name'), user.display_name)}<span class="act">${t(l, 'account.change')}</span></summary>
<form class="edit" method="post" action="/account/name">${common}
<label for="display_name">${t(l, 'account.new_name')}</label>
<input type="text" id="display_name" name="display_name" value="${user.display_name}" autocomplete="name" maxlength="64" required>
<button type="submit">${t(l, 'account.save_name')}</button></form></details>`

  const emailRow = html`<div class="row">${rowText(t(l, 'account.email'), user.email)}${
    user.email_verified
      ? html`<span class="state ok">${t(l, 'account.verified')}</span>`
      : html`<form method="post" action="/account/resend-verify" class="row-form">${common}<span class="state warn">${t(l, 'account.unverified')}</span><button type="submit" class="plain small">${t(l, 'account.resend')}</button></form>`
  }</div>`

  const passwordRow = passwords
    ? html`<details class="row"${o('password')}><summary>${rowText(t(l, 'account.password'), t(l, 'account.password_set'))}<span class="act">${t(l, 'account.change')}</span></summary>
<form class="edit" method="post" action="/account/password">${common}
<label for="current">${t(l, 'account.current_password')}</label>
<input type="password" id="current" name="current" autocomplete="current-password" required>
<label for="password">${t(l, 'account.new_password')}</label>
<input type="password" id="password" name="password" autocomplete="new-password" minlength="8" required>
<p class="hint">${t(l, 'account.password_hint')}</p>
<button type="submit">${t(l, 'account.edit_password')}</button></form></details>`
    : html`<details class="row"${o('password')}><summary>${rowText(t(l, 'account.password'), t(l, 'account.password_none'))}<span class="act">${t(l, 'account.set_password')}</span></summary>
<div class="edit"><p class="hint">${t(l, 'account.no_password')}</p>
<a class="button plain" href="/forgot?lang=${l}">${t(l, 'account.no_password_link')}</a></div></details>`

  const providerRows = shown.map((p) => {
    const linked = identities.find((i) => i.provider === p.key)
    const icon = html`<img class="row-icon" src="/icons/${p.key}.svg" alt="" width="24" height="24">`
    if (linked) {
      return html`<form method="post" action="/account/unlink" class="row">${common}${hidden('provider', p.key)}${icon}${rowText(p.label, linked.email ?? t(l, 'account.linked_as'))}<button type="submit" class="plain small">${t(l, 'account.unlink')}</button></form>`
    }
    return html`<div class="row">${icon}${rowText(p.label, t(l, 'account.not_linked'))}<a class="button plain small" href="/login/${p.key}?link=1&amp;lang=${l}">${t(l, 'account.link', { provider: p.label })}</a></div>`
  })

  const deleteRow = html`<details class="row danger"${o('delete')}><summary>${rowText(t(l, 'account.delete'), t(l, 'account.delete_sub'))}<span class="act" aria-hidden="true"></span></summary>
<div class="edit"><p class="hint">${t(l, 'account.delete_lead')}</p>
<form method="post" action="/account/delete">${common}
<label for="confirm_email">${t(l, 'account.delete_email')}</label>
<input type="email" id="confirm_email" name="email" autocomplete="off" required>
${passwords
  ? html`<label for="delete_password">${t(l, 'account.current_password')}</label>
<input type="password" id="delete_password" name="password" autocomplete="current-password" required>`
  : ''}
<button type="submit" class="danger">${t(l, 'account.delete_button')}</button></form></div></details>`

  return page(c, {
    locale: l,
    status,
    shell: 'settings',
    title: t(l, 'account.title'),
    body: html`<div class="profile"><span class="avatar" aria-hidden="true">${initial}</span><div><h1>${user.display_name}</h1><p>${user.email}</p></div></div>
${error ? notice('error', error) : ''}${info ? notice('ok', info) : ''}
<h2 class="group">${t(l, 'account.group_profile')}</h2>
<div class="list">${nameRow}${user.username ? html`<div class="row">${rowText(t(l, 'account.username'), user.username)}</div>` : ''}${emailRow}</div>
<h2 class="group">${t(l, 'account.group_signin')}</h2>
<div class="list">${passwordRow}${providerRows}</div>
<h2 class="group">${t(l, 'account.group_sessions')}</h2>
<div class="list"><div class="row">${rowText(t(l, 'account.this_browser'), t(l, 'account.this_browser_sub'))}<a class="button plain small" href="/logout">${t(l, 'account.signout')}</a></div>
<form method="post" action="/account/signout-all" class="row">${common}${rowText(t(l, 'account.everywhere'), t(l, 'account.everywhere_sub'))}<button type="submit" class="plain small">${t(l, 'account.signout_all')}</button></form></div>
<div class="list danger-zone">${deleteRow}</div>`,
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
  // Every other browser and App Center goes; this browser gets a fresh session. VNLF Social ends its sessions too.
  await signOutEverywhere(c.env.DB, me.user.id)
  await backchannelLogout(c, me.user.id, 'password')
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
  await backchannelLogout(c, me.user.id, 'deleted')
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
  await backchannelLogout(c, me.user.id, 'signout')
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
