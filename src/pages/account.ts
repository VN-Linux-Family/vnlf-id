import { Hono } from 'hono'
import type { Env } from '../env'
import { pickLocale, t } from '../lib/i18n'
import { currentUser, endSession } from '../store/sessions'
import { html, page } from './layout'

export const account = new Hono<{ Bindings: Env }>()

account.get('/account', async (c) => {
  const me = await currentUser(c)
  if (!me) return c.redirect(`/login?return_to=${encodeURIComponent('/account')}`, 302)
  const locale = pickLocale(c, c.req.query('lang'))
  const { user } = me
  return page(c, {
    locale,
    title: t(locale, 'account.title'),
    body: html`<h1>${t(locale, 'account.title')}</h1>
<dl>
<dt>${t(locale, 'account.name')}</dt><dd>${user.display_name}</dd>
${user.username ? html`<dt>${t(locale, 'account.username')}</dt><dd>${user.username}</dd>` : ''}
<dt>${t(locale, 'account.email')}</dt><dd>${user.email} (${t(locale, user.email_verified ? 'account.verified' : 'account.unverified')})</dd>
</dl>
<a class="button plain" href="/logout">${t(locale, 'account.signout')}</a>`,
  })
})

account.get('/logout', async (c) => {
  await endSession(c)
  const locale = pickLocale(c, c.req.query('lang'))
  return page(c, {
    locale,
    title: t(locale, 'signedout.title'),
    body: html`<h1>${t(locale, 'signedout.title')}</h1>
<p class="lead">${t(locale, 'signedout.lead')}</p>
<a class="button" href="/login">${t(locale, 'signedout.again')}</a>`,
  })
})
