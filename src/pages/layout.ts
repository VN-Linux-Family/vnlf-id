import type { Context } from 'hono'
import { html, raw } from 'hono/html'
import type { HtmlEscapedString } from 'hono/utils/html'
import { formActionSources } from '../clients'
import { type Locale, t } from '../lib/i18n'

// Browsers apply form-action to the redirects that follow a form post (sign in, then /authorize, then the
// client's redirect URI), so the clients' origins and the loopback must be allowed here.
export function securityHeaders(c: Context) {
  const formActions = ["'self'", ...formActionSources(c.env ?? {})]
  c.header(
    'Content-Security-Policy',
    `default-src 'self'; img-src 'self' data:; style-src 'self'; script-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action ${formActions.join(' ')}`,
  )
  c.header('X-Frame-Options', 'DENY')
  c.header('Referrer-Policy', 'no-referrer')
  c.header('X-Content-Type-Options', 'nosniff')
  c.header('Cache-Control', 'no-store')
}

// The same page in the other language. POST pages fall back to the sign-in page.
function switchHref(c: Context, locale: Locale) {
  const url = new URL(c.req.url)
  const path = c.req.method === 'GET' ? url.pathname : '/login'
  const params = c.req.method === 'GET' ? url.searchParams : new URLSearchParams()
  params.delete('ui_locales')
  params.set('lang', locale === 'vi' ? 'en' : 'vi')
  return `${path}?${params}`
}

type Body = HtmlEscapedString | Promise<HtmlEscapedString>

// Two shells. 'split' (the sign-in flow): the VNLF side with the places the account opens, and the form.
// 'settings' (the account page): a top bar and a settings column, as the CaramOS apps lay theirs out.
export function page(c: Context, opts: { locale: Locale; title: string; body: Body; status?: number; shell?: 'split' | 'settings' }) {
  securityHeaders(c)
  const l = opts.locale
  const other = html`<a class="lang" href="${switchHref(c, l)}" lang="${l === 'vi' ? 'en' : 'vi'}">${t(l, 'switch')}</a>`
  const brand = html`<a class="brand" href="/account"><img src="/logo.png" alt="" width="40" height="40"><span>${t(l, 'brand')}</span></a>`
  const place = (icon: string, name: string, where: string) =>
    html`<li><img src="${icon}" alt="" width="36" height="36"><span><b>${name}</b><small>${where}</small></span></li>`
  const shell =
    opts.shell === 'settings'
      ? html`<header class="topbar">${brand}${other}</header>
<main class="settings">${opts.body}</main>
<footer class="foot">${t(l, 'footer')}</footer>`
      : html`<div class="split">
<aside class="intro">${brand}
<p class="intro-lead">${t(l, 'intro.lead')}</p>
<ul class="places">${place('/logo.png', t(l, 'place.vnlf'), 'vietnamlinuxfamily.net')}${place('/logo.png', t(l, 'place.apps'), 'apps.vietnamlinuxfamily.net')}${place('/icons/app-center.svg', 'App Center', t(l, 'place.appcenter_where'))}</ul>
</aside>
<main class="panel"><div class="panel-top">${other}</div><div class="panel-body">${opts.body}</div></main>
</div>
<footer class="foot narrow-only">${t(l, 'footer')}</footer>`
  return c.html(
    html`<!doctype html>
<html lang="${l}">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="theme-color" content="#1d6b43">
<title>${opts.title} · ${t(l, 'brand')}</title>
<link rel="icon" href="/favicon.png">
<link rel="preload" href="/fonts/be-vietnam-pro-vietnamese-400-normal.woff2" as="font" type="font/woff2" crossorigin>
<link rel="stylesheet" href="/app.css">
</head>
<body class="${opts.shell === 'settings' ? 'is-settings' : 'is-split'}">
${shell}
</body>
</html>`,
    (opts.status ?? 200) as 200,
  )
}

export function hidden(name: string, value: string) {
  return html`<input type="hidden" name="${name}" value="${value}">`
}

export function notice(kind: 'error' | 'ok', text: string) {
  return html`<p class="notice ${kind}" role="${kind === 'error' ? 'alert' : 'status'}">${text}</p>`
}

export { html, raw }
