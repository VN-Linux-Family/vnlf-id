import assert from 'node:assert/strict'
import { test } from 'node:test'
import { merge, parseCsv, toSql } from './merge.mjs'

let n = 0
const ids = () => `new-${++n}`

const apps = (over = {}) => ({ id: 'a1', email: 'lan@example.com', password_hash: 'h'.repeat(64), salt: 's'.repeat(32), display_name: 'Lan (apps)', email_verified: 1, created_at: '2026-10-01 00:00:00', ...over })
const vnlf = (over = {}) => ({ id: 'v1', email_normalized: 'lan@example.com', password_hash: '$argon2id$v=19$m=65536,t=2,p=1$a$b', status: 'ACTIVE', username_normalized: 'lananh', display_name: 'Lan Anh', created_at: '2026-06-01 00:00:00', ...over })
const empty = { byEmail: {}, legacy: {}, usernames: [] }

test('apps only keeps the hash and the verified flag', () => {
  const out = merge({ apps: [apps()], vnlf: [], vnlfLinks: [], existing: empty, newId: ids })
  assert.equal(out.users.length, 1)
  assert.deepEqual(
    { email: out.users[0].email, email_verified: out.users[0].email_verified, username: out.users[0].username },
    { email: 'lan@example.com', email_verified: 1, username: null },
  )
  assert.deepEqual(out.credentials, [{ user_id: out.users[0].id, source: 'apps', kind: 'pbkdf2', hash: 'h'.repeat(64), salt: 's'.repeat(32), needs_email_check: 0 }])
  assert.deepEqual(out.legacy, [{ source: 'apps', legacy_id: 'a1', user_id: out.users[0].id }])
})

test('an apps row with no password gets no credential but keeps its account and legacy id', () => {
  const out = merge({ apps: [apps({ password_hash: '', salt: '' })], vnlf: [], vnlfLinks: [], existing: empty, newId: ids })
  assert.equal(out.users.length, 1)
  assert.equal(out.credentials.length, 0)
  assert.deepEqual(out.legacy, [{ source: 'apps', legacy_id: 'a1', user_id: out.users[0].id }])
})

test('a vnlf row with no password gets no credential', () => {
  for (const hash of ['', null]) {
    const out = merge({ apps: [], vnlf: [vnlf({ password_hash: hash })], vnlfLinks: [], existing: empty, newId: ids })
    assert.equal(out.users.length, 1)
    assert.equal(out.credentials.length, 0)
  }
})

test('vnlf only gets a legacy credential and its links; verified only with google of the same email', () => {
  const plain = merge({ apps: [], vnlf: [vnlf()], vnlfLinks: [{ provider: 'DISCORD', provider_user_id: 'd1', user_id: 'v1', email: 'x@example.com' }], existing: empty, newId: ids })
  assert.equal(plain.users[0].email_verified, 0)
  assert.equal(plain.users[0].username, 'lananh')
  assert.deepEqual(plain.credentials.map((c) => [c.source, c.kind, c.needs_email_check]), [['vnlf', 'argon2id_legacy', 0]])
  assert.deepEqual(plain.identities.map((i) => [i.provider, i.provider_user_id, i.needs_email_check]), [['discord', 'd1', 0]])

  const google = merge({ apps: [], vnlf: [vnlf()], vnlfLinks: [{ provider: 'google', provider_user_id: 'g1', user_id: 'v1', email: 'Lan@Example.com' }], existing: empty, newId: ids })
  assert.equal(google.users[0].email_verified, 1)
})

test('both: one account; the vnlf password and discord link need an email check', () => {
  const out = merge({ apps: [apps()], vnlf: [vnlf()], vnlfLinks: [{ provider: 'discord', provider_user_id: 'd1', user_id: 'v1', email: null }], existing: empty, newId: ids })
  assert.equal(out.users.length, 1)
  const u = out.users[0]
  assert.deepEqual([u.username, u.display_name, u.email_verified, u.created_at], ['lananh', 'Lan Anh', 1, '2026-06-01 00:00:00'])
  assert.deepEqual(out.credentials.map((c) => [c.source, c.needs_email_check]).sort(), [['apps', 0], ['vnlf', 1]])
  assert.deepEqual(out.identities.map((i) => i.needs_email_check), [1])
  assert.deepEqual(out.legacy.map((l) => l.source).sort(), ['apps', 'vnlf'])
})

test('both: a google link with the same email lifts the check', () => {
  const out = merge({ apps: [apps()], vnlf: [vnlf()], vnlfLinks: [{ provider: 'google', provider_user_id: 'g1', user_id: 'v1', email: 'lan@example.com' }, { provider: 'discord', provider_user_id: 'd1', user_id: 'v1', email: null }], existing: empty, newId: ids })
  assert.deepEqual(out.credentials.map((c) => c.needs_email_check), [0, 0])
  assert.deepEqual(out.identities.map((i) => i.needs_email_check), [0, 0])
})

test('both: an apps password with an unconfirmed apps email needs the check too', () => {
  const out = merge({ apps: [apps({ email_verified: 0 })], vnlf: [vnlf()], vnlfLinks: [{ provider: 'google', provider_user_id: 'g1', user_id: 'v1', email: 'lan@example.com' }], existing: empty, newId: ids })
  assert.deepEqual(Object.fromEntries(out.credentials.map((c) => [c.source, c.needs_email_check])), { apps: 1, vnlf: 0 })
})

test('pending deletion is skipped', () => {
  const out = merge({ apps: [], vnlf: [vnlf({ status: 'PENDING_DELETION' })], vnlfLinks: [], existing: empty, newId: ids })
  assert.equal(out.users.length, 0)
  assert.deepEqual(out.skipped, [{ source: 'vnlf', legacy_id: 'v1', reason: 'pending deletion' }])
})

test('a second run adds only the new vnlf users, and merges one whose email is already here with needs_email_check', () => {
  // v1 came in with its password on the first run.
  const existing = { byEmail: { 'lan@example.com': 'u-lan', 'hoa@example.com': 'u-hoa' }, legacy: { 'vnlf:v1': 'u-lan' }, usernames: ['lananh'], credentials: { 'u-lan': ['vnlf'] } }
  const out = merge({
    apps: [],
    vnlf: [vnlf(), vnlf({ id: 'v2', email_normalized: 'hoa@example.com', username_normalized: 'hoa' }), vnlf({ id: 'v3', email_normalized: 'minh@example.com', username_normalized: 'minh' })],
    vnlfLinks: [],
    existing,
    newId: ids,
  })
  assert.deepEqual(out.users.map((u) => u.email), ['minh@example.com'])
  assert.deepEqual(out.credentials.map((c) => [c.user_id, c.source, c.needs_email_check]), [['u-hoa', 'vnlf', 1], [out.users[0].id, 'vnlf', 0]])
  assert.deepEqual(out.usernameUpdates, [{ user_id: 'u-hoa', username: 'hoa' }])
  assert.deepEqual(out.legacy.map((l) => [l.legacy_id, l.user_id]), [['v2', 'u-hoa'], ['v3', out.users[0].id]])
})

test('username collisions keep the first and report the second in skipped', () => {
  const out = merge({ apps: [], vnlf: [vnlf({ id: 'v8', email_normalized: 'b@example.com', username_normalized: 'taken' })], vnlfLinks: [], existing: { ...empty, usernames: ['taken'] }, newId: ids })
  assert.equal(out.users[0].username, null)
  assert.deepEqual(out.skipped, [{ source: 'vnlf', legacy_id: 'v8', reason: 'username taken: taken' }])
})

test('csv with quotes, commas and new lines in names', () => {
  const rows = parseCsv('id,display_name\nv1,"Lan, ""Anh"""\nv2,"Hai\ndòng"\n')
  assert.deepEqual(rows, [{ id: 'v1', display_name: 'Lan, "Anh"' }, { id: 'v2', display_name: 'Hai\ndòng' }])
})

test('sql quotes strings and never updates existing rows by replace', () => {
  const out = merge({ apps: [apps({ display_name: "O'Brien" })], vnlf: [], vnlfLinks: [], existing: empty, newId: ids })
  const sql = toSql(out)
  assert.match(sql, /'O''Brien'/)
  assert.doesNotMatch(sql, /INSERT OR REPLACE|DELETE /)
  assert.match(sql, /INSERT OR IGNORE INTO users/)
})

test('apps first, VNLF later: the unconfirmed apps password already here needs the check once VNLF merges in', () => {
  const existing = { byEmail: { 'lan@example.com': 'u-lan' }, unconfirmed: ['u-lan'], legacy: { 'apps:a1': 'u-lan' }, usernames: [] }
  const out = merge({ apps: [apps({ email_verified: 0 })], vnlf: [vnlf()], vnlfLinks: [{ provider: 'google', provider_user_id: 'g1', user_id: 'v1', email: 'lan@example.com' }], existing, newId: ids })
  assert.deepEqual(out.flagExisting, ['u-lan'])
  const sql = toSql(out)
  const flag = sql.indexOf("UPDATE credentials SET needs_email_check = 1 WHERE user_id = 'u-lan';")
  assert.ok(flag > 0)
  assert.ok(flag < sql.indexOf('INSERT OR IGNORE INTO credentials'))
  assert.match(sql, /UPDATE identities SET needs_email_check = 1 WHERE user_id = 'u-lan';/)
})

test('a VNLF ID registrant with an unconfirmed address: a confirmed apps user merging in flags the registrant ways', () => {
  const existing = { byEmail: { 'lan@example.com': 'u-reg' }, unconfirmed: ['u-reg'], legacy: {}, usernames: [] }
  const out = merge({ apps: [apps()], vnlf: [], vnlfLinks: [], existing, newId: ids })
  assert.deepEqual(out.flagExisting, ['u-reg'])
  assert.deepEqual(out.credentials.map((c) => [c.user_id, c.source, c.needs_email_check]), [['u-reg', 'apps', 0]])
  // The apps proof belongs to the apps password, not to the registrant's own ways: no email_verified lift.
  assert.deepEqual(out.mergedInto, ['u-reg'])
  assert.doesNotMatch(toSql(out), /UPDATE users SET email_verified = 1 WHERE id = 'u-reg'/)
})

test('a flagged account loses its sessions and refresh tokens before anything merges in', () => {
  const existing = { byEmail: { 'lan@example.com': 'u-reg' }, unconfirmed: ['u-reg'], legacy: {}, usernames: [] }
  const sql = toSql(merge({ apps: [apps()], vnlf: [vnlf()], vnlfLinks: [], existing, newId: ids }))
  const firstInsert = sql.indexOf('INSERT OR IGNORE')
  for (const line of ["DELETE FROM sessions WHERE user_id = 'u-reg';", "UPDATE refresh_tokens SET revoked = 1 WHERE user_id = 'u-reg';"]) {
    const at = sql.indexOf(line)
    assert.ok(at > 0, line)
    assert.ok(at < firstInsert, line)
  }
})

test('a confirmed account already here keeps its own ways', () => {
  const existing = { byEmail: { 'lan@example.com': 'u-ok' }, unconfirmed: [], legacy: {}, usernames: [] }
  const out = merge({ apps: [apps()], vnlf: [vnlf({ id: 'v9', email_normalized: 'lan@example.com', username_normalized: 'x9' })], vnlfLinks: [], existing, newId: ids })
  assert.deepEqual(out.flagExisting, [])
  assert.doesNotMatch(toSql(out), /UPDATE (credentials|identities) SET needs_email_check/)
})

// A first run without password hashes, then a second run with them: the VNLF users already here get
// their old password, nothing else is added twice (design §2.1).
const imported = (over = {}) => ({ byEmail: { 'lan@example.com': 'u1' }, unconfirmed: [], legacy: { 'vnlf:v1': 'u1' }, usernames: ['lananh'], credentials: {}, ...over })

test('a vnlf user imported without a password gets it on a later run, and nothing else twice', () => {
  const out = merge({ apps: [], vnlf: [vnlf()], vnlfLinks: [{ provider: 'google', provider_user_id: 'g1', user_id: 'v1', email: 'lan@example.com' }], existing: imported(), newId: ids })
  assert.deepEqual(out.credentials, [{ user_id: 'u1', source: 'vnlf', kind: 'argon2id_legacy', hash: '$argon2id$v=19$m=65536,t=2,p=1$a$b', salt: '', needs_email_check: 0 }])
  assert.deepEqual([out.users, out.identities, out.legacy, out.usernameUpdates, out.flagExisting], [[], [], [], [], []])
})

test('a late vnlf password on an account merged with apps needs the email check unless google proves the email', () => {
  const existing = imported({ legacy: { 'vnlf:v1': 'u1', 'apps:a1': 'u1' }, credentials: { u1: ['apps'] } })
  const plain = merge({ apps: [], vnlf: [vnlf()], vnlfLinks: [], existing, newId: ids })
  assert.equal(plain.credentials[0].needs_email_check, 1)
  const proven = merge({ apps: [], vnlf: [vnlf()], vnlfLinks: [{ provider: 'google', provider_user_id: 'g1', user_id: 'v1', email: 'LAN@example.com' }], existing, newId: ids })
  assert.equal(proven.credentials[0].needs_email_check, 0)
})

test('no late vnlf password for an account that set its own password since, or already has one', () => {
  for (const sources of [['vnlf_id'], ['vnlf']]) {
    const out = merge({ apps: [], vnlf: [vnlf()], vnlfLinks: [], existing: imported({ credentials: { u1: sources } }), newId: ids })
    assert.deepEqual(out.credentials, [], sources.join())
  }
})

test('no late vnlf password without a hash or for an account pending deletion', () => {
  for (const row of [vnlf({ password_hash: '' }), vnlf({ password_hash: null }), vnlf({ status: 'PENDING_DELETION' })]) {
    assert.deepEqual(merge({ apps: [], vnlf: [row], vnlfLinks: [], existing: imported(), newId: ids }).credentials, [])
  }
})
