import { describe, expect, it } from 'vitest'
import { hashPassword, ipHash, newSalt, randomToken, safeEqual, sha256Hex, verifyPbkdf2 } from '../src/lib/crypto'

// Computed once with the apps site's own hashPassword (backend/src/lib/crypto.ts).
const APPS_SALT = '00112233445566778899aabbccddeeff'
const APPS_HASH = '68f1e4f67d498741d2f76f6c94acc3c2c48e5bc119227fd4570fea51b141b798'

describe('passwords', () => {
  it('an apps-site hash verifies', async () => {
    expect(await hashPassword('mật khẩu 1', APPS_SALT)).toBe(APPS_HASH)
    expect(await verifyPbkdf2('mật khẩu 1', APPS_HASH, APPS_SALT)).toBe(true)
  })

  it('a wrong password does not verify', async () => {
    expect(await verifyPbkdf2('mat khau 1', APPS_HASH, APPS_SALT)).toBe(false)
  })

  it('salts are 16 random bytes in hex', () => {
    const a = newSalt()
    expect(a).toMatch(/^[0-9a-f]{32}$/)
    expect(newSalt()).not.toBe(a)
  })
})

describe('tokens and hashes', () => {
  it('random tokens are base64url', () => {
    expect(randomToken()).toMatch(/^[A-Za-z0-9_-]{43}$/)
  })

  it('sha256Hex matches the known digest', async () => {
    expect(await sha256Hex('abc')).toBe('ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad')
  })

  it('safeEqual compares whole strings', () => {
    expect(safeEqual('abc', 'abc')).toBe(true)
    expect(safeEqual('abc', 'abd')).toBe(false)
    expect(safeEqual('abc', 'abcd')).toBe(false)
  })

  it('ipHash depends on the salt', async () => {
    expect(await ipHash('203.0.113.9', 'a')).not.toBe(await ipHash('203.0.113.9', 'b'))
  })
})
