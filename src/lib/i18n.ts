import type { Context } from 'hono'

export type Locale = 'vi' | 'en'

// Vietnamese is written first; English follows it.
const STRINGS = {
  'brand': ['Tài khoản VNLF', 'VNLF account'],
  'footer': ['Một tài khoản cho VNLF, trang ứng dụng và App Center.', 'One account for VNLF, the apps site and the App Center.'],
  'login.title': ['Đăng nhập', 'Sign in'],
  'login.lead': ['Dùng tài khoản VNLF hoặc tài khoản trang ứng dụng bạn đã có.', 'Use the VNLF or apps site account you already have.'],
  'login.identifier': ['Email hoặc tên người dùng', 'Email or username'],
  'login.password': ['Mật khẩu', 'Password'],
  'login.submit': ['Đăng nhập', 'Sign in'],
  'login.forgot': ['Quên mật khẩu?', 'Forgot your password?'],
  'login.register': ['Tạo tài khoản mới', 'Create an account'],
  'login.wrong': ['Email, tên người dùng hoặc mật khẩu chưa đúng. Kiểm tra lại rồi thử lần nữa.', 'The email, username or password is not right. Check them and try again.'],
  'login.limited': ['Bạn đã thử sai nhiều lần. Đợi 15 phút rồi thử lại, hoặc đặt lại mật khẩu.', 'Too many wrong tries. Wait 15 minutes and try again, or reset your password.'],
  'csrf': ['Trang này đã mở quá lâu. Tải lại trang rồi thử lại.', 'This page was open too long. Reload it and try again.'],
  'account.title': ['Tài khoản của bạn', 'Your account'],
  'account.name': ['Tên hiển thị', 'Display name'],
  'account.email': ['Email', 'Email'],
  'account.username': ['Tên người dùng', 'Username'],
  'account.verified': ['đã xác nhận', 'confirmed'],
  'account.unverified': ['chưa xác nhận', 'not confirmed yet'],
  'account.signout': ['Đăng xuất', 'Sign out'],
  'signedout.title': ['Bạn đã đăng xuất', 'You are signed out'],
  'signedout.lead': ['Tài khoản VNLF trên trình duyệt này đã đăng xuất.', 'Your VNLF account is signed out in this browser.'],
  'signedout.again': ['Đăng nhập lại', 'Sign in again'],
} as const satisfies Record<string, readonly [string, string]>

export type Key = keyof typeof STRINGS

export function t(locale: Locale, key: Key, vars: Record<string, string> = {}): string {
  let s: string = STRINGS[key][locale === 'en' ? 1 : 0]
  for (const [k, v] of Object.entries(vars)) s = s.replaceAll(`{${k}}`, v)
  return s
}

function supported(tag: string | undefined | null): Locale | null {
  const base = tag?.trim().toLowerCase().split(/[-_]/)[0]
  return base === 'vi' || base === 'en' ? base : null
}

// ui_locales (OIDC) or a form's lang field first, then the browser's Accept-Language; Vietnamese otherwise.
export function pickLocale(c: Context, formLang?: string): Locale {
  for (const tag of (c.req.query('ui_locales') ?? '').split(' ')) {
    const l = supported(tag)
    if (l) return l
  }
  const fromForm = supported(formLang)
  if (fromForm) return fromForm
  for (const part of (c.req.header('accept-language') ?? '').split(',')) {
    const l = supported(part.split(';')[0])
    if (l) return l
  }
  return 'vi'
}
