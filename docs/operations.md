# Running VNLF ID

## Resources (Cloudflare)

| What | Name | Notes |
|---|---|---|
| Worker | `vnlf-id` | custom domain `id.vietnamlinuxfamily.net` |
| D1 | `vnlf-id-db` | migrations in `migrations/`; Time Travel covers recent days |
| KV | `vnlf-id-limits` | Google discovery cache (rate-limit counters are in D1, table `limits`) |
| R2 | `vnlf-id-backups` | private; daily JSON of every table, 30 days kept |
| Cron | `17 3 * * *` | backup + purge of expired sessions, codes, links, limit counters |

## Secrets (names only; values never in the repo or logs)

`SIGNING_KEYS`, `CLIENT_SECRETS`, `IP_HASH_SALT`, `RESEND_API_KEY`, `GOOGLE_CLIENT_ID`, `GOOGLE_CLIENT_SECRET`,
`DISCORD_CLIENT_ID`, `DISCORD_CLIENT_SECRET`. Set with `npx wrangler secret put NAME`.
Old VNLF passwords are checked by VNLF Social with a token signed by `SIGNING_KEYS` (design §2.2): after a key
rotation, VNLF Social picks the new key up from `/jwks.json` by its `kid`.
Google and Discord buttons stay hidden while their secrets are unset.

Redirect URIs to register:
- Google Cloud console, OAuth client: `https://id.vietnamlinuxfamily.net/callback/google`
- Discord developer portal, OAuth2: `https://id.vietnamlinuxfamily.net/callback/discord`

## First deploy

```sh
npx wrangler d1 create vnlf-id-db            # put the id in wrangler.json
npx wrangler kv namespace create vnlf-id-limits   # put the id in wrangler.json
npx wrangler r2 bucket create vnlf-id-backups
npx wrangler d1 migrations apply vnlf-id-db --remote
node tools/gen-key.mjs | node -e 'process.stdin.on("data",d=>process.stdout.write(JSON.stringify([JSON.parse(d)])))' | npx wrangler secret put SIGNING_KEYS
npx wrangler deploy
node tools/smoke.mjs --issuer https://id.vietnamlinuxfamily.net --email … --password-file … [--register "Tên"]
```

## Key rotation

1. Make a new key; set `SIGNING_KEYS` to `[new, old]`. Tokens are now signed with the new key; both verify.
2. After 15 minutes (the longest token life), set `SIGNING_KEYS` to `[new]`.

## Import

See `tools/import/README.md`. The apps list can be imported at phase B; the VNLF list at phase D.

## Restore

1. Recent mistakes: D1 Time Travel (`npx wrangler d1 time-travel restore vnlf-id-db --timestamp …`).
2. Older: take `backups/YYYY-MM-DD.json` from R2 and load its tables into a fresh D1 with a small script
   (INSERT per row). Sessions and codes are not in backups; everyone signs in again.

## Quotas (free plan)

A sign-in is a handful of D1 reads and writes plus one PBKDF2 (100 000 rounds, the Workers maximum); a
wrong password on an account with both an apps and a VNLF ID password runs two. Measure the CPU time on
the real plan after the first deploy. Each attempt also writes two limit rows in D1.
KV is written once a day (Google discovery). All of this stays far inside the free limits at this size.

## CI

`docs/ci/test.yml` is the GitHub Actions job (typecheck, Worker tests, import-tool tests). It lives here until
someone with a token that has the `workflow` scope copies it to `.github/workflows/test.yml`. Until then, run
`npm run typecheck && npx vitest run && npm run test:tools` before merging.
