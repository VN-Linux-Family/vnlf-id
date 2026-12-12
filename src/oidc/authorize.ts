import { Hono } from 'hono'
import { findClient, redirectAllowed } from '../clients'
import type { Env } from '../env'
import { pickLocale, t } from '../lib/i18n'
import { html, page } from '../pages/layout'
import { issueCode } from '../store/codes'
import { currentUser } from '../store/sessions'
import { providers } from '../upstream/oauth'
import { SCOPES } from './tokens'

export const authorize = new Hono<{ Bindings: Env }>()

const CHALLENGE = /^[A-Za-z0-9._~-]{43,128}$/

authorize.get('/authorize', async (c) => {
  const q = c.req.query()
  const locale = pickLocale(c)
  const client = findClient(c.env, q.client_id)

  // Without a known client and an exact redirect URI there is nowhere safe to send an error.
  if (!client || !redirectAllowed(client, q.redirect_uri)) {
    return page(c, {
      locale,
      status: 400,
      title: t(locale, 'authorize.bad'),
      body: html`<h1>${t(locale, 'authorize.bad')}</h1><p class="lead">${t(locale, 'authorize.bad_lead')}</p><p><code>invalid_request</code></p>`,
    })
  }

  const back = (params: Record<string, string>) => {
    const url = new URL(q.redirect_uri)
    for (const [k, v] of Object.entries({ ...params, ...(q.state ? { state: q.state } : {}), iss: c.env.ISSUER })) url.searchParams.set(k, v)
    return c.redirect(url.toString(), 302)
  }

  if (q.response_type !== 'code') return back({ error: 'unsupported_response_type' })
  if (q.code_challenge_method !== 'S256' || !CHALLENGE.test(q.code_challenge ?? '')) {
    return back({ error: 'invalid_request', error_description: 'PKCE with S256 is required' })
  }
  const asked = (q.scope ?? '').split(' ').filter(Boolean)
  if (!asked.includes('openid')) return back({ error: 'invalid_scope', error_description: 'openid is required' })
  const scope = SCOPES.filter((s) => asked.includes(s)).join(' ')
  if ((q.nonce ?? '').length > 256 || (q.state ?? '').length > 1024) return back({ error: 'invalid_request' })

  const prompts = (q.prompt ?? '').split(' ')
  const me = prompts.includes('login') ? null : await currentUser(c)
  if (!me) {
    if (prompts.includes('none')) return back({ error: 'login_required' })
    const again = new URL(c.req.url)
    again.searchParams.delete('prompt')
    again.searchParams.delete('provider')
    again.searchParams.delete('screen')
    // provider=google|discord: the App Center's own buttons go straight to that provider.
    const provider = providers(c.env).find((p) => p.configured && p.key === q.provider)
    if (provider) return c.redirect(`/login/${provider.key}?${new URLSearchParams({ return_to: again.pathname + again.search, lang: locale })}`, 302)
    // screen=register: a site's "Tạo tài khoản VNLF" opens account creation, then comes back here.
    if (q.screen === 'register') return c.redirect(`/register?${new URLSearchParams({ return_to: again.pathname + again.search, lang: locale })}`, 302)
    const login = new URLSearchParams({ return_to: again.pathname + again.search })
    if (q.ui_locales) login.set('ui_locales', q.ui_locales)
    return c.redirect(`/login?${login}`, 302)
  }

  const code = await issueCode(c.env.DB, {
    client_id: client.id,
    user_id: me.user.id,
    redirect_uri: q.redirect_uri,
    code_challenge: q.code_challenge,
    nonce: q.nonce || null,
    scope,
    auth_time: me.auth_time,
  })
  return back({ code })
})
