// Builds import.sql from the two exported user lists. Prints counts only, never an email or a hash.
//   node tools/import/run.mjs --apps apps.json --vnlf vnlf.csv --links links.csv [--existing existing.json] --out import.sql
import { readFileSync, writeFileSync } from 'node:fs'
import { parseArgs } from 'node:util'
import { merge, parseCsv, toSql } from './merge.mjs'

const { values: args } = parseArgs({
  options: { apps: { type: 'string' }, vnlf: { type: 'string' }, links: { type: 'string' }, existing: { type: 'string' }, out: { type: 'string' } },
})
if (!args.out || (!args.apps && !args.vnlf)) {
  console.error('usage: run.mjs --apps apps.json --vnlf vnlf.csv --links links.csv [--existing existing.json] --out import.sql')
  process.exit(2)
}

// wrangler --json prints [{ results: [...] }]; a plain array of rows works too.
function rowsOf(path) {
  const data = JSON.parse(readFileSync(path, 'utf8'))
  if (Array.isArray(data) && data.length && Array.isArray(data[0]?.results)) return data.flatMap((d) => d.results)
  return data
}

const nullIfEmpty = (row, keys) => {
  for (const k of keys) if (row[k] === '') row[k] = null
  return row
}

const apps = args.apps ? rowsOf(args.apps) : []
const vnlf = args.vnlf ? parseCsv(readFileSync(args.vnlf, 'utf8')).map((r) => nullIfEmpty(r, ['username_normalized'])) : []
const vnlfLinks = args.links ? parseCsv(readFileSync(args.links, 'utf8')).map((r) => nullIfEmpty(r, ['email'])) : []

const existing = { byEmail: {}, unconfirmed: [], legacy: {}, usernames: [], credentials: {} }
if (args.existing) {
  for (const r of rowsOf(args.existing)) {
    if (r.k === 'user') {
      existing.byEmail[r.b] = r.a
      if (r.c) existing.usernames.push(r.c)
      if (Number(r.d) !== 1) existing.unconfirmed.push(r.a)
    } else if (r.k === 'legacy') existing.legacy[r.b] = r.a
    else if (r.k === 'cred') (existing.credentials[r.a] ??= []).push(r.b)
  }
}

const out = merge({ apps, vnlf, vnlfLinks, existing })
writeFileSync(args.out, toSql(out), { mode: 0o600 })

const count = (list, pick) => list.reduce((m, x) => ((m[pick(x)] = (m[pick(x)] ?? 0) + 1), m), {})
console.log(
  JSON.stringify(
    {
      read: { apps: apps.length, vnlf: vnlf.length, links: vnlfLinks.length },
      new_accounts: out.users.length,
      credentials: count(out.credentials, (c) => `${c.source}${c.needs_email_check ? ' (needs email check)' : ''}`),
      identities: count(out.identities, (i) => `${i.provider}${i.needs_email_check ? ' (needs email check)' : ''}`),
      merged_into_existing: new Set(out.mergedInto).size,
      existing_ways_flagged: out.flagExisting.length,
      skipped: count(out.skipped, (s) => s.reason.replace(/:.*/, '')),
      wrote: args.out,
    },
    null,
    1,
  ),
)
