import { describe, expect, it } from 'vitest'
import { buildMail } from '../src/lib/email'

const LINK = 'https://id.vietnamlinuxfamily.net/verify?token=abc&lang=vi'

describe('mails', () => {
  it('carry the VNLF logo, a button to the link and the link written out', () => {
    const mail = buildMail('verify', 'vi', 'lan@example.com', { name: 'Lan', link: LINK })
    expect(mail.subject).toBe('Xác nhận email tài khoản VNLF')
    expect(mail.html).toContain('<img src="https://id.vietnamlinuxfamily.net/logo.png"')
    expect(mail.html).toContain('alt="VNLF"')
    // The button and the written-out link both point at the link, with & escaped once.
    const href = 'href="https://id.vietnamlinuxfamily.net/verify?token=abc&amp;lang=vi"'
    expect(mail.html.split(href).length - 1).toBe(2)
    expect(mail.html).toContain('>Xác nhận email<')
    expect(mail.html).toContain('Chào Lan,')
    expect(mail.html).toContain('24 giờ')
    expect(mail.html).toMatch(/^<!doctype html>/i)
  })

  it('escape the name', () => {
    const mail = buildMail('reset', 'en', 'x@example.com', { name: '<b>Lan</b> & co', link: LINK })
    expect(mail.html).not.toContain('<b>Lan</b>')
    expect(mail.html).toContain('&lt;b&gt;Lan&lt;/b&gt; &amp; co')
  })

  it('keep a plain text part with the link', () => {
    const mail = buildMail('reset', 'en', 'x@example.com', { name: 'Lan', link: LINK })
    expect(mail.subject).toBe('Reset the password of your VNLF account')
    expect(mail.text).toContain(LINK)
    expect(mail.text).toContain('Hello Lan,')
    expect(mail.text).toContain('30 minutes')
  })

  it('confirm mails say not to open the link when it was not you', () => {
    const vi = buildMail('confirm', 'vi', 'x@example.com', { name: 'Lan', link: LINK })
    expect(vi.html).toContain('đừng mở liên kết')
    expect(vi.html).toContain('>Xác nhận đăng nhập<')
  })
})
