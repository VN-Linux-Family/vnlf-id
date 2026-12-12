import type { Context } from 'hono'
import { html, raw } from 'hono/html'
import type { HtmlEscapedString } from 'hono/utils/html'
import { type Locale, t } from '../lib/i18n'

// Browsers apply form-action to the redirects that follow a form post (sign in, then /authorize, then the
// client's redirect URI), so the clients' origins and the loopback must be allowed here.
let formActions: string[] = ["'self'"]

export function setFormActions(sources: string[]) {
  formActions = ["'self'", ...sources]
}

export function securityHeaders(c: Context) {
  c.header(
    'Content-Security-Policy',
    `default-src 'self'; img-src 'self' data:; style-src 'self'; script-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action ${formActions.join(' ')}`,
  )
  c.header('X-Frame-Options', 'DENY')
  c.header('Referrer-Policy', 'no-referrer')
  c.header('X-Content-Type-Options', 'nosniff')
  c.header('Cache-Control', 'no-store')
}

type Body = HtmlEscapedString | Promise<HtmlEscapedString>

export function page(c: Context, opts: { locale: Locale; title: string; body: Body; status?: number }) {
  securityHeaders(c)
  return c.html(
    html`<!doctype html>
<html lang="${opts.locale}">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>${opts.title} · ${t(opts.locale, 'brand')}</title>
<link rel="icon" href="/favicon.png">
<link rel="stylesheet" href="/app.css">
</head>
<body>
<main>
<a class="brand" href="/account"><img src="/logo.png" alt="" width="40" height="40">${t(opts.locale, 'brand')}</a>
<div class="card">${opts.body}</div>
<footer>${t(opts.locale, 'footer')}</footer>
</main>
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
