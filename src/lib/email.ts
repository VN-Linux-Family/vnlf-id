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

const TEXTS = {
  verify: {
    vi: ['Xác nhận email tài khoản VNLF', 'Chào {name},\n\nMở liên kết dưới đây để xác nhận email của tài khoản VNLF:\n{link}\n\nLiên kết dùng được trong 24 giờ. Nếu bạn không tạo tài khoản này, cứ bỏ qua thư.'],
    en: ['Confirm the email of your VNLF account', 'Hello {name},\n\nOpen this link to confirm the email of your VNLF account:\n{link}\n\nThe link works for 24 hours. If you did not create this account, ignore this email.'],
  },
  reset: {
    vi: ['Đặt lại mật khẩu tài khoản VNLF', 'Chào {name},\n\nMở liên kết dưới đây để đặt mật khẩu mới cho tài khoản VNLF:\n{link}\n\nLiên kết dùng được trong 30 phút. Nếu bạn không yêu cầu, cứ bỏ qua thư; mật khẩu cũ vẫn dùng được.'],
    en: ['Reset the password of your VNLF account', 'Hello {name},\n\nOpen this link to set a new password for your VNLF account:\n{link}\n\nThe link works for 30 minutes. If you did not ask for this, ignore this email; your password stays the same.'],
  },
  confirm: {
    vi: ['Xác nhận đăng nhập tài khoản VNLF', 'Chào {name},\n\nTài khoản VNLF và tài khoản trang ứng dụng của bạn vừa được gộp làm một. Có người vừa đăng nhập bằng một cách đăng nhập cũ. Nếu đó là bạn, mở liên kết dưới đây trên đúng trình duyệt vừa đăng nhập:\n{link}\n\nLiên kết dùng được trong 24 giờ. Nếu không phải bạn, đừng mở liên kết, và hãy đặt lại mật khẩu.'],
    en: ['Confirm a sign-in to your VNLF account', 'Hello {name},\n\nYour VNLF and apps site accounts were merged into one. Someone just signed in with an older sign-in method. If that was you, open this link in the same browser:\n{link}\n\nThe link works for 24 hours. If it was not you, do not open the link, and reset your password.'],
  },
} as const

function escapeHtml(s: string) {
  return s.replace(/[&<>"']/g, (ch) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' })[ch]!)
}

export function buildMail(purpose: keyof typeof TEXTS, locale: Locale, to: string, vars: { name: string; link: string }): Mail {
  const [subject, body] = TEXTS[purpose][locale]
  const text = body.replace('{name}', vars.name).replace('{link}', vars.link)
  const html = escapeHtml(text)
    .replace(escapeHtml(vars.link), `<a href="${escapeHtml(vars.link)}">${escapeHtml(vars.link)}</a>`)
    .replace(/\n/g, '<br>')
  return { to, subject, text, html: `<div style="font-family:system-ui,sans-serif;line-height:1.5">${html}</div>` }
}

export function maskEmail(email: string): string {
  const [local, domain] = email.split('@')
  return `${local.slice(0, 1)}***@${domain}`
}
