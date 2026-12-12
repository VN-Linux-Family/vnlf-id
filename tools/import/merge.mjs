// Merges the apps site and VNLF Social user lists into VNLF ID rows (design §2.1).
// Pure functions; run.mjs does the file work.

const norm = (s) => String(s ?? '').trim().toLowerCase()

function earliest(a, b) {
  if (!a) return b
  if (!b) return a
  return a < b ? a : b
}

/**
 * @param {{ apps: any[], vnlf: any[], vnlfLinks: any[], existing: { byEmail?: Record<string,string>, legacy?: Record<string,string>, usernames?: string[] }, newId?: () => string }} input
 */
export function merge({ apps, vnlf, vnlfLinks, existing, newId = () => crypto.randomUUID() }) {
  const out = { users: [], credentials: [], identities: [], legacy: [], skipped: [], usernameUpdates: [], mergedInto: [], flagExisting: [] }
  const byEmail = new Map(Object.entries(existing.byEmail ?? {}))
  // Accounts already in VNLF ID whose email nobody has proven yet. When another side merges into one,
  // its own ways (a password set at registration, an apps password imported alone earlier) were made
  // by whoever typed that address, maybe not its owner: they need the email check too (design §2.1).
  const unconfirmed = new Set(existing.unconfirmed ?? [])
  const flag = (userId) => {
    if (unconfirmed.has(userId) && !out.flagExisting.includes(userId)) out.flagExisting.push(userId)
  }
  const legacyMap = existing.legacy ?? {}
  const usernames = new Set((existing.usernames ?? []).map(norm))
  // Credential sources per account already here, and the accounts an apps user went into.
  const credSources = existing.credentials ?? {}
  const appsMerged = new Set(Object.entries(legacyMap).filter(([k]) => k.startsWith('apps:')).map(([, id]) => id))

  const links = new Map()
  for (const l of vnlfLinks) {
    const list = links.get(l.user_id) ?? []
    list.push({ provider: norm(l.provider), provider_user_id: String(l.provider_user_id), email: l.email ? norm(l.email) : null })
    links.set(l.user_id, list)
  }

  const appsByEmail = new Map()
  for (const a of apps) if (!legacyMap[`apps:${a.id}`]) appsByEmail.set(norm(a.email), a)

  const takeUsername = (wanted, source, legacyId) => {
    const name = wanted ? norm(wanted) : ''
    if (!name) return null
    if (usernames.has(name)) {
      out.skipped.push({ source, legacy_id: legacyId, reason: `username taken: ${name}` })
      return null
    }
    usernames.add(name)
    return name
  }

  // A VNLF user imported by an earlier run without its password hash gets it now, under the same email
  // check rule as a first import (merged with apps and no Google link with this address: check). Not
  // when the account set its own password since (that replaced every password it had) or has one.
  const lateVnlfPassword = (v, userId) => {
    if (!v.password_hash || v.status === 'PENDING_DELETION') return
    const have = credSources[userId] ?? []
    if (have.includes('vnlf') || have.includes('vnlf_id')) return
    const email = norm(v.email_normalized)
    const proven = (links.get(v.id) ?? []).some((l) => l.provider === 'google' && l.email === email)
    const check = appsMerged.has(userId) && !proven
    out.credentials.push({ user_id: userId, source: 'vnlf', kind: 'argon2id_legacy', hash: v.password_hash, salt: '', needs_email_check: check ? 1 : 0 })
  }

  const addApps = (a, userId, needsCheck) => {
    // An apps row with no password (an account made without one) gets no credential: an empty hash
    // would show "password set" and ask for a password nobody has.
    if (a.password_hash) {
      out.credentials.push({ user_id: userId, source: 'apps', kind: 'pbkdf2', hash: a.password_hash, salt: a.salt, needs_email_check: needsCheck ? 1 : 0 })
    }
    out.legacy.push({ source: 'apps', legacy_id: String(a.id), user_id: userId })
  }

  // VNLF first, so a merged account keeps its community username and display name.
  for (const v of vnlf) {
    const known = legacyMap[`vnlf:${v.id}`]
    if (known) {
      lateVnlfPassword(v, known)
      continue
    }
    if (v.status === 'PENDING_DELETION') {
      out.skipped.push({ source: 'vnlf', legacy_id: String(v.id), reason: 'pending deletion' })
      continue
    }
    const email = norm(v.email_normalized)
    const vLinks = links.get(v.id) ?? []
    const vnlfProven = vLinks.some((l) => l.provider === 'google' && l.email === email)
    const a = appsByEmail.get(email)
    if (a) appsByEmail.delete(email)
    const appsProven = !!a && Number(a.email_verified) === 1
    const existingId = byEmail.get(email)

    let userId
    if (existingId) {
      userId = existingId
      flag(existingId)
      out.mergedInto.push(existingId)
      const username = takeUsername(v.username_normalized, 'vnlf', String(v.id))
      if (username) out.usernameUpdates.push({ user_id: userId, username })
      // No email_verified lift for an account already here: a proof on the merging side belongs to that
      // side's ways, not to whoever registered this account (a confirmed account needs no lift).
    } else {
      userId = newId()
      out.users.push({
        id: userId,
        email,
        email_verified: vnlfProven || appsProven ? 1 : 0,
        username: takeUsername(v.username_normalized, 'vnlf', String(v.id)),
        display_name: (v.display_name || a?.display_name || email.split('@')[0]).slice(0, 80),
        created_at: earliest(v.created_at, a?.created_at),
      })
      byEmail.set(email, userId)
    }

    // Merged with another account (here or already in VNLF ID): VNLF never checked emails, so its ways
    // need the email check unless a Google link with this address proves them.
    const merged = !!existingId || !!a
    const vnlfCheck = merged && !vnlfProven
    if (v.password_hash) {
      out.credentials.push({ user_id: userId, source: 'vnlf', kind: 'argon2id_legacy', hash: v.password_hash, salt: '', needs_email_check: vnlfCheck ? 1 : 0 })
    }
    for (const l of vLinks) {
      if (l.provider !== 'google' && l.provider !== 'discord') continue
      out.identities.push({ ...l, user_id: userId, needs_email_check: vnlfCheck ? 1 : 0 })
    }
    out.legacy.push({ source: 'vnlf', legacy_id: String(v.id), user_id: userId })
    if (a) addApps(a, userId, !appsProven)
  }

  for (const [email, a] of appsByEmail) {
    const proven = Number(a.email_verified) === 1
    const existingId = byEmail.get(email)
    if (existingId) {
      flag(existingId)
      out.mergedInto.push(existingId)
      addApps(a, existingId, !proven)
      continue
    }
    const userId = newId()
    out.users.push({ id: userId, email, email_verified: proven ? 1 : 0, username: null, display_name: (a.display_name || email.split('@')[0]).slice(0, 80), created_at: a.created_at })
    byEmail.set(email, userId)
    addApps(a, userId, false)
  }
  return out
}

// RFC 4180 with a header row; fields may hold quotes, commas and new lines.
export function parseCsv(text) {
  const rows = []
  let row = []
  let field = ''
  let quoted = false
  for (let i = 0; i < text.length; i++) {
    const ch = text[i]
    if (quoted) {
      if (ch === '"' && text[i + 1] === '"') {
        field += '"'
        i++
      } else if (ch === '"') quoted = false
      else field += ch
    } else if (ch === '"') quoted = true
    else if (ch === ',') {
      row.push(field)
      field = ''
    } else if (ch === '\n' || ch === '\r') {
      if (ch === '\r' && text[i + 1] === '\n') i++
      row.push(field)
      field = ''
      if (row.length > 1 || row[0] !== '') rows.push(row)
      row = []
    } else field += ch
  }
  if (field !== '' || row.length) {
    row.push(field)
    rows.push(row)
  }
  const [header, ...body] = rows
  return body.map((r) => Object.fromEntries(header.map((h, i) => [h, r[i] ?? ''])))
}

function lit(v) {
  if (v === null || v === undefined) return 'NULL'
  if (typeof v === 'number') return String(v)
  return `'${String(v).replace(/\u0000/g, '').replace(/'/g, "''")}'`
}

// Only inserts that skip what is already there, and guarded updates: a second run never overwrites.
// Users go in without a username; usernames are set afterwards only where free, so a clash can never
// drop an account row.
export function toSql(out) {
  const lines = ['-- VNLF ID import. Generated by tools/import/run.mjs. Holds password hashes: keep private.']
  // First, before any insert: the existing ways of unconfirmed accounts that something merges into get
  // the email check, and whoever holds a session or refresh token there now is signed out (they may
  // have registered someone else's address; the merge must not hand them that person's old accounts).
  for (const id of out.flagExisting ?? []) {
    lines.push(`DELETE FROM sessions WHERE user_id = ${lit(id)};`)
    lines.push(`UPDATE refresh_tokens SET revoked = 1 WHERE user_id = ${lit(id)};`)
    lines.push(`UPDATE credentials SET needs_email_check = 1 WHERE user_id = ${lit(id)};`)
    lines.push(`UPDATE identities SET needs_email_check = 1 WHERE user_id = ${lit(id)};`)
  }
  for (const u of out.users) {
    lines.push(`INSERT OR IGNORE INTO users (id, email, email_verified, display_name, created_at) VALUES (${[u.id, u.email, u.email_verified, u.display_name, u.created_at ?? new Date().toISOString().slice(0, 19).replace('T', ' ')].map(lit).join(', ')});`)
  }
  for (const c of out.credentials) {
    lines.push(`INSERT OR IGNORE INTO credentials (user_id, source, kind, hash, salt, needs_email_check) VALUES (${[c.user_id, c.source, c.kind, c.hash, c.salt, c.needs_email_check].map(lit).join(', ')});`)
  }
  for (const i of out.identities) {
    lines.push(`INSERT OR IGNORE INTO identities (provider, provider_user_id, user_id, email, needs_email_check) VALUES (${[i.provider, i.provider_user_id, i.user_id, i.email, i.needs_email_check].map(lit).join(', ')});`)
  }
  for (const l of out.legacy) {
    lines.push(`INSERT OR IGNORE INTO legacy_ids (source, legacy_id, user_id) VALUES (${[l.source, l.legacy_id, l.user_id].map(lit).join(', ')});`)
  }
  const named = [...out.users.filter((u) => u.username).map((u) => ({ user_id: u.id, username: u.username })), ...out.usernameUpdates]
  for (const n of named) {
    lines.push(`UPDATE users SET username = ${lit(n.username)} WHERE id = ${lit(n.user_id)} AND username IS NULL AND NOT EXISTS (SELECT 1 FROM users WHERE username = ${lit(n.username)});`)
  }
  return lines.join('\n') + '\n'
}
