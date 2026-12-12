import type { Context } from 'hono'
import { getCookie, setCookie } from 'hono/cookie'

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
  'login.legacy_down': ['Mật khẩu VNLF cũ của bạn cần được VNLF kiểm tra một lần, nhưng lúc này chưa kết nối được VNLF. Đặt lại mật khẩu qua email (bấm Quên mật khẩu), hoặc đăng nhập bằng Google hay Discord.', 'Your old VNLF password must be checked by VNLF once, but VNLF cannot be reached right now. Reset your password by email (Forgot your password), or sign in with Google or Discord.'],
  'csrf': ['Trang này đã mở quá lâu. Tải lại trang rồi thử lại.', 'This page was open too long. Reload it and try again.'],
  'account.title': ['Tài khoản của bạn', 'Your account'],
  'account.name': ['Tên hiển thị', 'Display name'],
  'account.email': ['Email', 'Email'],
  'account.username': ['Tên người dùng', 'Username'],
  'account.verified': ['Đã xác nhận', 'Confirmed'],
  'account.unverified': ['Chưa xác nhận', 'Not confirmed yet'],
  'account.signout': ['Đăng xuất', 'Sign out'],
  'signedout.title': ['Bạn đã đăng xuất', 'You are signed out'],
  'signedout.lead': ['Tài khoản VNLF trên trình duyệt này đã đăng xuất.', 'Your VNLF account is signed out in this browser.'],
  'signedout.again': ['Đăng nhập lại', 'Sign in again'],
  'register.title': ['Tạo tài khoản VNLF', 'Create a VNLF account'],
  'register.lead': ['Dùng được cho VNLF, trang ứng dụng và App Center.', 'It works for VNLF, the apps site and the App Center.'],
  'register.email': ['Email', 'Email'],
  'register.name': ['Tên hiển thị', 'Display name'],
  'register.password': ['Mật khẩu (ít nhất 8 ký tự)', 'Password (at least 8 characters)'],
  'register.submit': ['Tạo tài khoản', 'Create account'],
  'register.have': ['Đã có tài khoản? Đăng nhập', 'Already have an account? Sign in'],
  'register.bad_email': ['Email này chưa đúng. Kiểm tra lại giúp mình.', 'This email does not look right. Please check it.'],
  'register.bad_name': ['Nhập tên hiển thị, tối đa 64 ký tự.', 'Enter a display name, up to 64 characters.'],
  'register.taken': ['Email này đã có tài khoản. Đăng nhập, hoặc đặt lại mật khẩu nếu bạn quên.', 'This email already has an account. Sign in, or reset the password if you forgot it.'],
  'register.limited': ['Mạng này đã tạo nhiều tài khoản trong một giờ qua. Thử lại sau.', 'Many accounts were created from this network in the last hour. Try again later.'],
  'password.short': ['Mật khẩu cần ít nhất 8 ký tự.', 'The password needs at least 8 characters.'],
  'password.same': ['Mật khẩu không được trùng với email.', 'The password cannot be the same as the email.'],
  'verify.title': ['Xác nhận email', 'Confirm your email'],
  'verify.lead': ['Bấm nút dưới đây để xác nhận email {email}.', 'Press the button to confirm the email {email}.'],
  'verify.button': ['Xác nhận email', 'Confirm email'],
  'verify.done': ['Email đã được xác nhận. Cảm ơn bạn.', 'Your email is confirmed. Thank you.'],
  'verify.continue': ['Về trang tài khoản', 'Go to your account'],
  'token.used': ['Liên kết này đã dùng rồi. Nếu cần, gửi lại liên kết mới.', 'This link was already used. Ask for a new one if you need it.'],
  'token.expired': ['Liên kết này đã hết hạn. Gửi lại liên kết mới để làm tiếp.', 'This link has expired. Ask for a new one to go on.'],
  'token.invalid': ['Liên kết này không đúng. Kiểm tra lại, hoặc gửi lại liên kết mới.', 'This link is not right. Check it, or ask for a new one.'],
  'forgot.title': ['Quên mật khẩu', 'Forgot your password'],
  'forgot.lead': ['Nhập email hoặc tên người dùng. Mình sẽ gửi liên kết đặt mật khẩu mới tới email của tài khoản.', 'Enter your email or username. We will email a link to set a new password.'],
  'forgot.submit': ['Gửi liên kết', 'Send the link'],
  'forgot.sent': ['Nếu có tài khoản này, liên kết đặt lại mật khẩu đã được gửi tới email của nó. Liên kết dùng được trong 30 phút.', 'If this account exists, a reset link was sent to its email. The link works for 30 minutes.'],
  'reset.title': ['Đặt mật khẩu mới', 'Set a new password'],
  'reset.lead': ['Mật khẩu mới dùng cho mọi nơi đăng nhập bằng tài khoản VNLF. Các trình duyệt khác đang đăng nhập sẽ bị đăng xuất.', 'The new password works everywhere you sign in with your VNLF account. Other browsers are signed out.'],
  'reset.password': ['Mật khẩu mới (ít nhất 8 ký tự)', 'New password (at least 8 characters)'],
  'reset.submit': ['Lưu mật khẩu', 'Save password'],
  'confirm.title': ['Kiểm tra email của bạn', 'Check your email'],
  'confirm.lead': ['Tài khoản VNLF và tài khoản trang ứng dụng của bạn đã được gộp làm một. Để chắc đây là bạn, mình đã gửi một liên kết tới {email}. Mở liên kết đó trên trình duyệt này.', 'Your VNLF and apps site accounts were merged into one. To make sure this is you, we sent a link to {email}. Open it in this browser.'],
  'confirm.ask': ['Bấm nút dưới đây để xác nhận người vừa đăng nhập là bạn.', 'Press the button to confirm that it was you who just signed in.'],
  'confirm.button': ['Đúng, là mình', 'Yes, it was me'],
  'confirm.done': ['Đã xác nhận. Đăng nhập lại để tiếp tục.', 'Confirmed. Sign in again to go on.'],
  'confirm.continue': ['Đăng nhập lại', 'Sign in again'],
  'confirm.wrong_browser': ['Mở liên kết này trên đúng trình duyệt bạn vừa đăng nhập. Nếu không phải bạn vừa đăng nhập, cứ bỏ qua và đặt lại mật khẩu.', 'Open this link in the same browser you just signed in with. If it was not you, ignore it and reset your password.'],
  'up.with': ['Đăng nhập bằng {provider}', 'Sign in with {provider}'],
  'up.failed': ['Đăng nhập bằng {provider} chưa được. Thử lại, hoặc đăng nhập bằng mật khẩu.', 'Signing in with {provider} did not work. Try again, or sign in with your password.'],
  'up.taken': ['Tài khoản {provider} này đã nối với một tài khoản VNLF khác.', 'This {provider} account is already linked to another VNLF account.'],
  'up.signin_first': ['Email {email} đã có tài khoản VNLF. Đăng nhập bằng mật khẩu trước, rồi nối {provider} trong trang tài khoản. Quên mật khẩu thì đặt lại qua email.', 'The email {email} already has a VNLF account. Sign in with your password first, then link {provider} on your account page. Forgot the password? Reset it by email.'],
  'up.no_email': ['{provider} chưa xác nhận email của bạn, nên chưa tạo được tài khoản. Xác nhận email bên {provider}, hoặc tạo tài khoản bằng email.', '{provider} has not confirmed your email, so no account can be made. Confirm it at {provider}, or create an account with your email.'],
  'account.ways': ['Cách đăng nhập', 'Ways to sign in'],
  'account.password': ['Mật khẩu', 'Password'],
  'account.link': ['Nối {provider}', 'Link {provider}'],
  'account.unlink': ['Bỏ nối', 'Unlink'],
  'account.signout_all': ['Đăng xuất mọi nơi', 'Sign out everywhere'],
  'up.confirm_first': ['Xác nhận email của tài khoản trước, rồi mới nối Google hoặc Discord. Liên kết xác nhận nằm trong thư VNLF đã gửi.', 'Confirm the account email first, then link Google or Discord. The confirmation link is in the email VNLF sent.'],
  'account.last_way': ['Đây là cách đăng nhập duy nhất còn lại, nên chưa bỏ nối được. Đặt mật khẩu trước (Quên mật khẩu).', 'This is your only way to sign in, so it cannot be unlinked. Set a password first (Forgot your password).'],
  'authorize.bad': ['Liên kết đăng nhập này không đúng', 'This sign-in link is not right'],
  'authorize.bad_lead': ['Ứng dụng đã mở trang này với thông tin không hợp lệ. Quay lại ứng dụng và thử lại; nếu vẫn lỗi, báo cho VNLF.', 'The app opened this page with details that are not valid. Go back to the app and try again; if it keeps failing, tell VNLF.'],
  'switch': ['English', 'Tiếng Việt'],
  'account.resend': ['Gửi lại liên kết xác nhận', 'Send the confirmation link again'],
  'account.resent': ['Đã gửi liên kết xác nhận tới {email}. Nếu chưa thấy, xem cả thư mục Spam; mỗi 5 phút gửi được một lần.', 'A confirmation link was sent to {email}. If you do not see it, check the spam folder; one link can be sent every 5 minutes.'],
  'login.lead_for': ['Đăng nhập để tiếp tục vào {app}. Dùng tài khoản VNLF hoặc tài khoản trang ứng dụng bạn đã có.', 'Sign in to continue to {app}. Use the VNLF or apps site account you already have.'],
  'register.lead_for': ['Tạo tài khoản để dùng {app}. Tài khoản này cũng dùng được cho VNLF, trang ứng dụng và App Center.', 'Create an account to use {app}. It also works for VNLF, the apps site and the App Center.'],
  'account.edit_name': ['Đổi tên hiển thị', 'Change the display name'],
  'account.new_name': ['Tên hiển thị mới', 'New display name'],
  'account.save_name': ['Lưu tên', 'Save the name'],
  'account.edit_password': ['Đổi mật khẩu', 'Change the password'],
  'account.current_password': ['Mật khẩu hiện tại', 'Current password'],
  'account.new_password': ['Mật khẩu mới (ít nhất 8 ký tự)', 'New password (at least 8 characters)'],
  'account.password_hint': ['Các trình duyệt và máy khác đang đăng nhập, kể cả App Center, sẽ bị đăng xuất.', 'Other browsers and computers signed in, the App Center included, are signed out.'],
  'account.set_password': ['Đặt mật khẩu', 'Set a password'],
  'account.no_password': ['Tài khoản này chưa có mật khẩu, bạn đang đăng nhập bằng Google hoặc Discord. Muốn có mật khẩu, nhận liên kết đặt mật khẩu qua email.', 'This account has no password: you sign in with Google or Discord. To get one, have a link sent to your email.'],
  'account.no_password_link': ['Gửi liên kết đặt mật khẩu', 'Send a link to set a password'],
  'account.wrong_current': ['Mật khẩu hiện tại chưa đúng.', 'The current password is not right.'],
  'account.password_changed': ['Đã đổi mật khẩu. Các trình duyệt và máy khác đã bị đăng xuất.', 'Password changed. Other browsers and computers were signed out.'],
  'account.delete': ['Xoá tài khoản', 'Delete the account'],
  'account.delete_lead': ['Xoá hẳn tài khoản VNLF này. Sau đó bạn không đăng nhập được VNLF, trang ứng dụng và App Center bằng tài khoản này nữa. Việc này không hoàn tác được.', 'This deletes your VNLF account for good. You can no longer sign in to VNLF, the apps site or the App Center with it. It cannot be undone.'],
  'account.delete_email': ['Gõ email của tài khoản để xác nhận', 'Type the account email to confirm'],
  'account.delete_button': ['Xoá tài khoản vĩnh viễn', 'Delete the account for good'],
  'account.delete_wrong_email': ['Email vừa gõ không khớp với email của tài khoản.', 'That email does not match the account.'],
  'account.deleted_title': ['Đã xoá tài khoản', 'Account deleted'],
  'account.deleted_lead': ['Tài khoản VNLF của bạn đã được xoá. Cảm ơn bạn đã dùng VNLF.', 'Your VNLF account was deleted. Thank you for using VNLF.'],
  'intro.lead': ['Một tài khoản để đăng nhập ở mọi nơi của VNLF.', 'One account to sign in everywhere at VNLF.'],
  'place.vnlf': ['Cộng đồng VNLF', 'The VNLF community'],
  'place.apps': ['Trang ứng dụng', 'The apps site'],
  'place.appcenter_where': ['trên máy CaramOS', 'on CaramOS computers'],
  'login.or': ['hoặc', 'or'],
  'account.group_profile': ['Thông tin', 'Profile'],
  'account.group_signin': ['Cách đăng nhập', 'Ways to sign in'],
  'account.group_sessions': ['Phiên đăng nhập', 'Sessions'],
  'account.change': ['Đổi', 'Change'],
  'account.password_set': ['Đã đặt mật khẩu', 'Password set'],
  'account.password_none': ['Chưa có mật khẩu', 'No password yet'],
  'account.linked_as': ['Đã nối', 'Linked'],
  'account.not_linked': ['Chưa nối', 'Not linked'],
  'account.this_browser': ['Trình duyệt này', 'This browser'],
  'account.this_browser_sub': ['Bạn đang đăng nhập ở đây', 'You are signed in here'],
  'account.everywhere': ['Mọi nơi', 'Everywhere'],
  'account.everywhere_sub': ['Mọi trình duyệt và máy, kể cả App Center và trình duyệt này', 'Every browser and computer, the App Center and this browser included'],
  'account.delete_sub': ['Xoá hẳn, không hoàn tác được', 'For good; it cannot be undone'],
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

// Vietnamese unless asked otherwise: ui_locales (OIDC, from the app), a form's lang field, a ?lang= link
// (the footer switch, remembered in a cookie). Browsers' Accept-Language is not used: many people here
// run an English browser but want Vietnamese pages.
export function pickLocale(c: Context, formLang?: string): Locale {
  for (const tag of (c.req.query('ui_locales') ?? '').split(' ')) {
    const l = supported(tag)
    if (l) return l
  }
  const fromForm = supported(formLang)
  if (fromForm) return fromForm
  const fromLink = supported(c.req.query('lang'))
  if (fromLink) {
    setCookie(c, 'vnlf_lang', fromLink, { path: '/', secure: true, sameSite: 'Lax', maxAge: 365 * 24 * 3600, prefix: 'host' })
    return fromLink
  }
  return supported(getCookie(c, 'vnlf_lang', 'host')) ?? 'vi'
}
