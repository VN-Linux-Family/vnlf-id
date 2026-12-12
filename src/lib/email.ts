import type { Env } from '../env'
import type { Locale } from './i18n'

export type Mail = { to: string; subject: string; text: string; html: string }

const FROM = 'VNLF <noreply@vietnamlinuxfamily.net>'

// Resend, as the apps site. Without a key (local dev) nothing is sent and only the purpose is logged.
export async function sendEmail(env: Env, mail: Mail, purpose: string): Promise<boolean> {
  if (!env.RESEND_API_KEY) {
    console.log(`email not sent (no RESEND_API_KEY): ${purpose}`)
    return false
  }
  try {
    const res = await fetch('https://api.resend.com/emails', {
      method: 'POST',
      headers: { authorization: `Bearer ${env.RESEND_API_KEY}`, 'content-type': 'application/json' },
      body: JSON.stringify({ from: FROM, ...mail }),
    })
    if (!res.ok) console.log(`email failed: ${purpose} ${res.status}`)
    return res.ok
  } catch {
    console.log(`email failed: ${purpose} network`)
    return false
  }
}

type Parts = { subject: string; preheader: string; heading: string; intro: string; button: string; expiry: string; ignore: string }

const TEXTS: Record<'verify' | 'reset' | 'confirm', Record<Locale, Parts>> = {
  verify: {
    vi: {
      subject: 'Xác nhận email tài khoản VNLF',
      preheader: 'Một bước nữa là tài khoản VNLF của bạn dùng được.',
      heading: 'Xác nhận email của bạn',
      intro: 'Bấm nút dưới đây để xác nhận email của tài khoản VNLF.',
      button: 'Xác nhận email',
      expiry: 'Liên kết dùng được trong 24 giờ.',
      ignore: 'Nếu bạn không tạo tài khoản này, cứ bỏ qua thư.',
    },
    en: {
      subject: 'Confirm the email of your VNLF account',
      preheader: 'One more step and your VNLF account is ready.',
      heading: 'Confirm your email',
      intro: 'Press the button below to confirm the email of your VNLF account.',
      button: 'Confirm email',
      expiry: 'The link works for 24 hours.',
      ignore: 'If you did not create this account, ignore this email.',
    },
  },
  reset: {
    vi: {
      subject: 'Đặt lại mật khẩu tài khoản VNLF',
      preheader: 'Liên kết đặt mật khẩu mới, dùng được trong 30 phút.',
      heading: 'Đặt mật khẩu mới',
      intro: 'Bấm nút dưới đây để đặt mật khẩu mới cho tài khoản VNLF.',
      button: 'Đặt mật khẩu mới',
      expiry: 'Liên kết dùng được trong 30 phút.',
      ignore: 'Nếu bạn không yêu cầu, cứ bỏ qua thư; mật khẩu cũ vẫn dùng được.',
    },
    en: {
      subject: 'Reset the password of your VNLF account',
      preheader: 'A link to set a new password, good for 30 minutes.',
      heading: 'Set a new password',
      intro: 'Press the button below to set a new password for your VNLF account.',
      button: 'Set a new password',
      expiry: 'The link works for 30 minutes.',
      ignore: 'If you did not ask for this, ignore this email; your password stays the same.',
    },
  },
  confirm: {
    vi: {
      subject: 'Xác nhận đăng nhập tài khoản VNLF',
      preheader: 'Có người vừa đăng nhập bằng một cách đăng nhập cũ.',
      heading: 'Có phải bạn vừa đăng nhập?',
      intro:
        'Tài khoản VNLF và tài khoản trang ứng dụng của bạn vừa được gộp làm một. Có người vừa đăng nhập bằng một cách đăng nhập cũ. Nếu đó là bạn, bấm nút dưới đây trên đúng trình duyệt vừa đăng nhập.',
      button: 'Xác nhận đăng nhập',
      expiry: 'Liên kết dùng được trong 24 giờ.',
      ignore: 'Nếu không phải bạn, đừng mở liên kết, và hãy đặt lại mật khẩu.',
    },
    en: {
      subject: 'Confirm a sign-in to your VNLF account',
      preheader: 'Someone just signed in with an older sign-in method.',
      heading: 'Was it you signing in?',
      intro:
        'Your VNLF and apps site accounts were merged into one. Someone just signed in with an older sign-in method. If that was you, press the button below in the same browser.',
      button: 'Confirm sign-in',
      expiry: 'The link works for 24 hours.',
      ignore: 'If it was not you, do not open the link, and reset your password.',
    },
  },
}

const COMMON = {
  vi: {
    hello: 'Chào {name},',
    brand: 'Tài khoản VNLF',
    fallback: 'Nút không bấm được? Chép liên kết này vào trình duyệt:',
    footer: 'Thư tự động từ Tài khoản VNLF. Một tài khoản cho VNLF, trang ứng dụng và App Center.',
  },
  en: {
    hello: 'Hello {name},',
    brand: 'VNLF account',
    fallback: 'Button not working? Copy this link into your browser:',
    footer: 'An automatic email from VNLF account. One account for VNLF, the apps site and the App Center.',
  },
} as const

function escapeHtml(s: string) {
  return s.replace(/[&<>"']/g, (ch) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' })[ch]!)
}

// Mail clients drop <style> and web fonts more often than not: every style is inline, the layout is
// tables, and the font falls back to the system's. The look follows the VNLF ID pages.
const FONT = "font-family:'Be Vietnam Pro',-apple-system,'Segoe UI',Roboto,Helvetica,Arial,sans-serif;"
const text = (size: number, color: string, extra = '') => `${FONT}font-size:${size}px;line-height:1.6;color:${color};${extra}`

export function buildMail(purpose: keyof typeof TEXTS, locale: Locale, to: string, vars: { name: string; link: string }): Mail {
  const t = TEXTS[purpose][locale]
  const c = COMMON[locale]
  const hello = c.hello.replace('{name}', vars.name)
  // Every link in these mails points at VNLF ID itself, so its origin is where the logo lives.
  const origin = new URL(vars.link).origin
  const e = escapeHtml
  const link = e(vars.link)

  const plain = `${hello}\n\n${t.intro}\n${vars.link}\n\n${t.expiry} ${t.ignore}\n\n--\n${c.footer}\n${origin}`

  const html = `<!doctype html>
<html lang="${locale}">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="color-scheme" content="light">
<meta name="supported-color-schemes" content="light">
<title>${e(t.subject)}</title>
</head>
<body style="margin:0;padding:0;background:#eef2ef;">
<div style="display:none;max-height:0;overflow:hidden;opacity:0;color:#eef2ef;">${e(t.preheader)}</div>
<table role="presentation" width="100%" cellpadding="0" cellspacing="0" border="0" style="background:#eef2ef;">
<tr><td align="center" style="padding:32px 16px;">
<table role="presentation" width="100%" cellpadding="0" cellspacing="0" border="0" style="max-width:560px;">
<tr><td style="padding:0 4px 20px;">
<table role="presentation" cellpadding="0" cellspacing="0" border="0"><tr>
<td style="vertical-align:middle;"><img src="${e(origin)}/logo.png" width="40" height="40" alt="VNLF" style="display:block;border:0;outline:none;width:40px;height:40px;"></td>
<td style="vertical-align:middle;padding-left:12px;${text(17, '#0e3a24', 'font-weight:600;')}">${e(c.brand)}</td>
</tr></table>
</td></tr>
<tr><td style="background:#ffffff;border:1px solid #dbe2dd;border-radius:16px;padding:36px 36px 32px;">
<h1 style="margin:0 0 16px;${text(24, '#16201a', 'font-weight:600;line-height:1.3;')}">${e(t.heading)}</h1>
<p style="margin:0 0 12px;${text(16, '#16201a')}">${e(hello)}</p>
<p style="margin:0 0 28px;${text(16, '#16201a')}">${e(t.intro)}</p>
<table role="presentation" cellpadding="0" cellspacing="0" border="0"><tr>
<td style="border-radius:10px;background:#1d6b43;"><a href="${link}" style="display:inline-block;padding:14px 28px;border-radius:10px;${text(16, '#ffffff', 'font-weight:600;line-height:1.2;text-decoration:none;')}">${e(t.button)}</a></td>
</tr></table>
<p style="margin:28px 0 0;${text(14, '#5a665f')}">${e(t.expiry)} ${e(t.ignore)}</p>
<hr style="border:0;border-top:1px solid #dbe2dd;margin:24px 0;">
<p style="margin:0;${text(13, '#5a665f')}">${e(c.fallback)}<br><a href="${link}" style="color:#1d6b43;word-break:break-all;">${link}</a></p>
</td></tr>
<tr><td align="center" style="padding:20px 8px 0;${text(12, '#5a665f', 'text-align:center;')}">${e(c.footer)}<br><a href="${e(origin)}" style="color:#5a665f;">${e(new URL(origin).host)}</a></td></tr>
</table>
</td></tr>
</table>
</body>
</html>`

  return { to, subject: t.subject, text: plain, html }
}

export function maskEmail(email: string): string {
  const [local, domain] = email.split('@')
  return `${local.slice(0, 1)}***@${domain}`
}
