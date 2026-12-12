import { type Context, Hono } from 'hono'
import { deleteCookie, getCookie, setCookie } from 'hono/cookie'
import type { Env } from '../env'
import { base64url, randomToken, safeEqual } from '../lib/crypto'
import { type Locale, pickLocale, t } from '../lib/i18n'
import { askEmailCheck } from '../pages/confirmEmail'
import { html, notice, page } from '../pages/layout'
import { loginForm, safeReturnTo } from '../pages/login'
import { backchannelLogout } from '../oidc/backchannel'
import { currentUser, sessionHash, signOutEverywhere, startSession } from '../store/sessions'
import { createUser, findById, findByEmail, findIdentity, linkIdentity, markEmailVerified } from '../store/users'
import { discordProvider } from './discord'
import { googleProvider } from './google'
import type { Provider } from './provider'

type C = Context<{ Bindings: Env }>
// link: hash of the session cookie that started a link from the account page.
type Saved = { p: string; s: string; v: string; r: string; l: Locale; link?: string }

const COOKIE = 'vnlf_up'

export function providers(env: Env): Provider[] {
  return [googleProvider(env), discordProvider(env)]
}

function providerOf(c: C): Provider | null {
  const p = providers(c.env).find((x) => x.key === c.req.param('provider'))
  return p?.configured ? p : null
}

async function challengeOf(verifier: string): Promise<string> {
  return base64url(new Uint8Array(await crypto.subtle.digest('SHA-256', new TextEncoder().encode(verifier))))
}

function readSaved(c: C): Saved | null {
  const raw = getCookie(c, COOKIE, 'host')
  deleteCookie(c, COOKIE, { path: '/', secure: true, prefix: 'host' })
  if (!raw) return null
  try {
    return JSON.parse(atob(raw.replace(/-/g, '+').replace(/_/g, '/'))) as Saved
  } catch {
    return null
  }
}

function confirmFirst(c: C, locale: Locale) {
  return page(c, {
    locale,
    status: 403,
    title: t(locale, 'account.title'),
    body: html`<h1>${t(locale, 'account.title')}</h1>${notice('error', t(locale, 'up.confirm_first'))}
<a class="button" href="/account">${t(locale, 'verify.continue')}</a>`,
  })
}

export const upstream = new Hono<{ Bindings: Env }>()

upstream.get('/login/:provider', async (c) => {
  const provider = providerOf(c)
  if (!provider) return c.notFound()
  const locale = pickLocale(c)
  let link: string | undefined
  if (c.req.query('link')) {
    const me = await currentUser(c)
    if (!me) return c.redirect(`/login?return_to=${encodeURIComponent('/account')}`, 302)
    // Someone may have registered this address before its owner: nothing gets linked until the
    // mailbox is proven, and a reset by the owner then starts clean.
    if (!me.user.email_verified) return confirmFirst(c, locale)
    link = (await sessionHash(c)) ?? undefined
  }
  const saved: Saved = { p: provider.key, s: randomToken(), v: randomToken(), r: link ? '/account' : safeReturnTo(c.req.query('return_to')), l: locale, link }
  setCookie(c, COOKIE, base64url(new TextEncoder().encode(JSON.stringify(saved))), {
    path: '/',
    httpOnly: true,
    secure: true,
    sameSite: 'Lax',
    maxAge: 600,
    prefix: 'host',
  })
  const url = await provider.authorizeUrl({ redirectUri: `${c.env.ISSUER}/callback/${provider.key}`, state: saved.s, challenge: await challengeOf(saved.v) })
  return c.redirect(url, 302)
})

upstream.get('/callback/:provider', async (c) => {
  const provider = providerOf(c)
  if (!provider) return c.notFound()
  const saved = readSaved(c)
  const locale = saved?.l ?? pickLocale(c)
  const returnTo = safeReturnTo(saved?.r)
  const fail = (key: Parameters<typeof t>[1], status: number, vars: Record<string, string> = {}) =>
    loginForm(c, locale, { returnTo, error: t(locale, key, { provider: provider.label, ...vars }), status })

  const state = c.req.query('state') ?? ''
  if (!saved || saved.p !== provider.key || !safeEqual(saved.s, state)) return fail('up.failed', 400)
  const code = c.req.query('code')
  if (!code) return fail('up.failed', 400)

  let profile
  try {
    profile = await provider.exchange({ code, verifier: saved.v, redirectUri: `${c.env.ISSUER}/callback/${provider.key}` })
  } catch {
    return fail('up.failed', 502)
  }
  const known = await findIdentity(c.env.DB, provider.key, profile.id)

  // Linking from the account page: the signed-in account gets this provider.
  if (saved.link) {
    const me = await currentUser(c)
    const hash = await sessionHash(c)
    if (!me || !hash || !safeEqual(hash, saved.link)) return fail('up.failed', 400)
    if (!me.user.email_verified) return confirmFirst(c, locale)
    if (known && known.user_id !== me.user.id) return fail('up.taken', 409)
    if (!known) {
      try {
        await linkIdentity(c.env.DB, { provider: provider.key, provider_user_id: profile.id, user_id: me.user.id, email: profile.email })
      } catch {
        return fail('up.taken', 409)
      }
    }
    return c.redirect('/account', 302)
  }

  if (known) {
    const user = await findById(c.env.DB, known.user_id)
    if (!user || user.status !== 'active') return fail('up.failed', 403)
    if (known.needs_email_check) return askEmailCheck(c, locale, user, `identity:${provider.key}:${profile.id}`, returnTo)
    await startSession(c, user.id)
    return c.redirect(returnTo, 302)
  }

  // A new link. A provider-confirmed email proves the mailbox, so it signs in to the account with that
  // email and links it (owner 2026-12-12: "google thì cứ vào"). An unconfirmed email from the provider
  // proves nothing, so that one still asks to sign in first.
  const sameEmail = profile.email ? await findByEmail(c.env.DB, profile.email) : null
  if (sameEmail) {
    if (!profile.emailVerified || sameEmail.status !== 'active') {
      return fail('up.signin_first', 409, { email: sameEmail.email })
    }
    try {
      await linkIdentity(c.env.DB, { provider: provider.key, provider_user_id: profile.id, user_id: sameEmail.id, email: profile.email })
    } catch {
      return fail('up.signin_first', 409, { email: sameEmail.email })
    }
    // An unconfirmed account may have been registered by someone else with this address: the mailbox
    // owner now takes it. Its email counts as confirmed, every earlier session ends (here and, through
    // back-channel logout, on VNLF Social), and its password and other links need one email check
    // before they work again, so only the mailbox owner can keep using them.
    if (!sameEmail.email_verified) {
      await c.env.DB.batch([
        c.env.DB.prepare('UPDATE credentials SET needs_email_check = 1 WHERE user_id = ?').bind(sameEmail.id),
        c.env.DB
          .prepare('UPDATE identities SET needs_email_check = 1 WHERE user_id = ? AND NOT (provider = ? AND provider_user_id = ?)')
          .bind(sameEmail.id, provider.key, profile.id),
      ])
      await markEmailVerified(c.env.DB, sameEmail.id)
      await signOutEverywhere(c.env.DB, sameEmail.id)
      await backchannelLogout(c, sameEmail.id, 'signout')
    }
    await startSession(c, sameEmail.id)
    return c.redirect(returnTo, 302)
  }
  if (!profile.email || !profile.emailVerified) return fail('up.no_email', 409)

  const name = profile.name.trim().slice(0, 64) || profile.email.split('@')[0]
  const user = await createUser(c.env.DB, { email: profile.email, display_name: name, email_verified: true })
  await linkIdentity(c.env.DB, { provider: provider.key, provider_user_id: profile.id, user_id: user.id, email: profile.email })
  await startSession(c, user.id)
  return c.redirect(returnTo, 302)
})
