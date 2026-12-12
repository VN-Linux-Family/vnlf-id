# VNLF ID core Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Ship `https://id.vietnamlinuxfamily.net`, an OpenID Connect provider holding the merged accounts of VNLF Social and the apps site, with password, Google and Discord sign-in.

**Architecture:** A Hono app on a Cloudflare Worker. Data lives in D1, rate limits in KV, daily backups in R2. Pages are server-rendered HTML. Tokens are ES256 JWTs signed with `jose`; codes, refresh tokens and sessions are opaque and stored as SHA-256. A Node tool merges the two exported user lists into SQL for D1. Phase A of `docs/design.md` §7.

**Tech Stack:** TypeScript, Hono 4, jose 6, Cloudflare Workers + D1 + KV + R2, wrangler 4, vitest with `@cloudflare/vitest-pool-workers` (tests run in workerd with real D1/KV bindings), Node 22 for `tools/`.

**Spec:** `docs/design.md`

## Global Constraints

- Runtime dependencies: `hono`, `jose`, nothing else. Dev: `wrangler`, `typescript`, `vitest`, `@cloudflare/vitest-pool-workers`, `@cloudflare/workers-types`.
- `wrangler.json`: name `vnlf-id`, `compatibility_date` `2026-12-01`, bindings `DB` (D1 `vnlf-id-db`), `LIMITS` (KV), `BACKUPS` (R2 `vnlf-id-backups`), cron `17 3 * * *`, route `id.vietnamlinuxfamily.net` with `custom_domain: true`.
- Password hashes compatible with the apps site byte for byte: PBKDF2, SHA-256, 100 000 iterations, 32-byte key, 16-byte salt, both as lowercase hex.
- Lifetimes (design §3.1):
  - code 60 s; access token 900 s; id token 900 s;
  - refresh token 30 days from last use; session 30 days;
  - email confirmation link 24 h; reset link 30 min.
- Issuer `https://id.vietnamlinuxfamily.net` (env `ISSUER`, overridable for tests and local dev).
- Never log or echo passwords, tokens, codes, secrets or cookies. Tools never print secrets.
- Copy is Vietnamese first, with English. Write it spoken and plain: no emoji, no marketing phrases. Errors say what to do next.
- Every form carries the CSRF token; every state-changing route checks it.
- Rate limits (design §5):
  - 10 failed sign-ins per 15 min per account and per IP;
  - 5 registrations per hour per IP;
  - 1 email per 5 min per account and purpose.

## Review Focus

- **Two App Center processes refresh at the same moment.** The second must not sign the person out. Re-using a refresh token within 30 s of its rotation returns a fresh pair in the same chain. Reuse after 30 s revokes the chain. (Task 9.)
- **The import runs again before VNLF Social switches over.**
  - New VNLF users are added; existing ones are left as they are.
  - A VNLF user whose email already belongs to a VNLF ID account is merged with `needs_email_check`. (Task 10.)
- **Google sign-in with the email of an existing password account** links to it: Google's `email_verified` proves the address. A Discord email links only when Discord says `verified` and the account has no `needs_email_check`. Otherwise Discord makes no link and asks to sign in first. (Task 7.)
- **Sign-in input with stray spaces or capitals** (`"  Lan@Example.COM "`, `"  LanAnh "`) finds the account. An email with an IME-mangled character finds none and gets the generic error, not a crash. (Task 4.)
- **Redirect URI tricks fail with `invalid_request` before any redirect:** `http://127.0.0.1:8000/callback/../x`, `http://127.0.0.1.evil.com/callback`, `http://evil@127.0.0.1:8000/callback`, `http://localhost:8000/callback` for `caramos-app-center`, `https://apps-api.vietnamlinuxfamily.net/api/auth/vnlf/callback?x=1`. (Task 8.)

---

### Task 1: Scaffold, schema, health

**Files:**
- Create: `package.json`, `tsconfig.json`, `wrangler.json`, `vitest.config.ts`, `src/index.ts`, `src/env.ts`, `migrations/0001_init.sql`, `test/health.test.ts`, `README.md`, `.gitignore`

**Interfaces:**
- Produces: `type Env` in `src/env.ts`, with fields:
  - bindings `DB: D1Database`, `LIMITS: KVNamespace`, `BACKUPS: R2Bucket`;
  - vars `ISSUER: string`, `DEV_CLIENTS?: string`, `VNLF_SOCIAL_URL: string`;
  - secrets `SIGNING_KEYS: string`, `RESEND_API_KEY?: string`, `GOOGLE_CLIENT_ID?: string`, `GOOGLE_CLIENT_SECRET?: string`, `DISCORD_CLIENT_ID?: string`, `DISCORD_CLIENT_SECRET?: string`, `CLIENT_SECRETS: string`, `LEGACY_VERIFY_SECRET?: string`, `IP_HASH_SALT: string`.
- Produces: `app` (Hono) exported default from `src/index.ts` with `fetch` and `scheduled`.
- Schema `migrations/0001_init.sql`:
  - `users(id TEXT PK, email TEXT UNIQUE NOT NULL, email_verified INT NOT NULL DEFAULT 0, username TEXT UNIQUE, display_name TEXT NOT NULL, status TEXT NOT NULL DEFAULT 'active' CHECK(status IN ('active','disabled')), created_at, updated_at)`
  - `credentials(user_id → users ON DELETE CASCADE, kind TEXT CHECK(kind IN ('pbkdf2','argon2id_legacy')), hash TEXT NOT NULL, salt TEXT NOT NULL DEFAULT '', needs_email_check INT NOT NULL DEFAULT 0, created_at, PRIMARY KEY(user_id, kind))`
  - `identities(provider TEXT CHECK(provider IN ('google','discord')), provider_user_id TEXT, user_id → users, email TEXT, needs_email_check INT NOT NULL DEFAULT 0, created_at, PRIMARY KEY(provider, provider_user_id), UNIQUE(user_id, provider))`
  - `legacy_ids(source TEXT CHECK(source IN ('apps','vnlf')), legacy_id TEXT, user_id → users, PRIMARY KEY(source, legacy_id))`
  - `sessions(id_hash TEXT PK, user_id → users, auth_time INT, expires_at INT, created_at)`
  - `auth_codes(code_hash TEXT PK, client_id, user_id, redirect_uri, code_challenge, nonce, scope, auth_time INT, expires_at INT, used INT NOT NULL DEFAULT 0)`
  - `refresh_tokens(id_hash TEXT PK, family_id TEXT, client_id, user_id, scope, expires_at INT, rotated_at INT, revoked INT NOT NULL DEFAULT 0, next_hash TEXT)`
  - `email_tokens(token_hash TEXT PK, user_id, purpose TEXT CHECK(purpose IN ('verify','reset','confirm')), expires_at INT, used INT NOT NULL DEFAULT 0)`
  - times are Unix seconds (INT) except `created_at`/`updated_at` (`datetime('now')`).

- [ ] **Step 1: Write the failing test** `test/health.test.ts`, `GET /healthz returns ok and sees D1`: `SELF.fetch('https://id.test/healthz')` → status 200, body `{ ok: true, users: 0 }`.
- [ ] **Step 2: Run `npx vitest run test/health.test.ts`.** Expected: FAIL (no route).
- [ ] **Step 3: Implement** the scaffold. `vitest.config.ts` uses `defineWorkersConfig` and applies `migrations/` with `readD1Migrations` in a `test/apply-migrations.ts` setup file. `GET /healthz` counts `users`.
- [ ] **Step 4: Run `npx vitest run`.** Expected: PASS. `npx wrangler deploy --dry-run --outdir /tmp/vnlf-id-dry` bundles.
- [ ] **Step 5: Commit** `Scaffold VNLF ID: Worker, D1 schema, health check`.

### Task 2: Crypto and signing keys

**Files:**
- Create: `src/lib/crypto.ts`, `src/lib/keys.ts`, `tools/gen-key.mjs`
- Test: `test/crypto.test.ts`, `test/keys.test.ts`

**Interfaces:**
- Produces, in `src/lib/crypto.ts`:
  - `hashPassword(password: string, saltHex: string): Promise<string>`
  - `newSalt(): string`
  - `verifyPbkdf2(password, hashHex, saltHex): Promise<boolean>`, constant-time
  - `randomToken(bytes = 32): string` (base64url)
  - `sha256Hex(text: string): Promise<string>`
  - `safeEqual(a: string, b: string): boolean`
  - `ipHash(ip: string, salt: string): Promise<string>`
- Produces, in `src/lib/keys.ts`:
  - `signJwt(env: Env, claims: Record<string, unknown>, ttlSeconds: number): Promise<string>`: ES256, header `kid`, signed with the first key of `SIGNING_KEYS`.
  - `publicJwks(env: Env): Promise<{ keys: JWK[] }>`: public parts only, each with `kid`, `alg: 'ES256'`, `use: 'sig'`.
  - `verifyJwt(env: Env, token: string, audience: string | string[]): Promise<JWTPayload | null>`
- `tools/gen-key.mjs` prints a new private JWK. The `kid` is the date plus random. The JWK goes straight into `wrangler secret put SIGNING_KEYS` through a pipe, never into a file in the repo.

- [ ] **Step 1: Write the failing tests:**
  - `an apps-site hash verifies`: fixture salt `00112233445566778899aabbccddeeff`, password `mật khẩu 1`, expected hex computed once with the apps site's own `hashPassword` (store the value in the test). Also: `verifyPbkdf2` with a wrong password → false.
  - `jwks has no private part`: no `d` in any key.
  - `a signed token verifies for its audience only`.
  - `an expired token is refused`.
  - `a token signed by an unknown kid is refused`.
- [ ] **Step 2: Run `npx vitest run test/crypto.test.ts test/keys.test.ts`.** Expected: FAIL.
- [ ] **Step 3: Implement.** PBKDF2 through WebCrypto with the constants in Global Constraints; `jose` `importJWK`, `SignJWT`, `jwtVerify` against a local JWKS built from `SIGNING_KEYS`.
- [ ] **Step 4: Run the same command.** Expected: PASS.
- [ ] **Step 5: Commit** `Passwords compatible with the apps site; ES256 keys and JWKS`.

### Task 3: User store

**Files:**
- Create: `src/store/users.ts`
- Test: `test/users.test.ts`

**Interfaces:**
- Consumes: `hashPassword`, `newSalt`, `verifyPbkdf2` (Task 2).
- Produces:
  - `type User = { id, email, email_verified: boolean, username: string | null, display_name, status }`
  - `normalize(identifier: string): string`: trim and lowercase.
  - `findByLogin(db, identifier): Promise<User | null>`: an identifier containing `@` is an email, anything else a username.
  - `findById(db, id)`
  - `createUser(db, { email, display_name, password }): Promise<User>`: new UUID; pbkdf2 credential.
  - `setPassword(db, userId, password)`: replaces every credential with one pbkdf2 credential, `needs_email_check` 0.
  - `credentialsOf(db, userId): Promise<Credential[]>`
  - `markEmailVerified(db, userId)`: also clears `needs_email_check` on the user's credentials and identities.
  - `linkIdentity(db, { provider, provider_user_id, user_id, email, needs_email_check })`
  - `findIdentity(db, provider, providerUserId)`
  - `legacyUser(db, source, legacyId)`

- [ ] **Step 1: Write the failing tests:**
  - `login finds an account by email or username whatever the spaces and case`: `"  Lan@Example.COM "` and `"  LanAnh "` both find the user; `"lan@example.cóm"` finds none.
  - `createUser refuses a taken email`: throws `EmailTaken`.
  - `markEmailVerified clears needs_email_check everywhere`
  - `setPassword leaves one pbkdf2 credential`
- [ ] **Step 2: Run `npx vitest run test/users.test.ts`.** Expected: FAIL.
- [ ] **Step 3: Implement** with prepared statements only.
- [ ] **Step 4: Run.** Expected: PASS.
- [ ] **Step 5: Commit** `User store: accounts, credentials, links, old ids`.

### Task 4: Sessions, CSRF, limits, pages shell, password sign-in

**Files:**
- Create:
  - `src/store/sessions.ts`, `src/lib/csrf.ts`, `src/lib/limits.ts`, `src/lib/i18n.ts`
  - `src/pages/layout.ts`, `src/pages/login.ts`, `src/pages/account.ts`
  - `public/logo.svg` (copy of the VNLF logo, served through the Worker's assets)
- Test: `test/login.test.ts`

**Interfaces:**
- Consumes: Task 3.
- Produces:
  - `startSession(c, userId): Promise<void>`: sets cookie `vnlf_id`.
  - `currentUser(c): Promise<{ user: User, auth_time: number } | null>`
  - `endSession(c)`
  - `csrfToken(c): string` and `checkCsrf(c, formToken): boolean`, double-submit with cookie `vnlf_csrf`.
  - `limit(env, key: string, max: number, windowSeconds: number): Promise<boolean>`: true while under the limit.
  - `t(locale, key, vars?)` and `pickLocale(c): 'vi' | 'en'`.
  - `page(c, { title, body })`: sets the CSP and `X-Frame-Options: DENY`. The CSP's `form-action` lists `'self'`, the origins of every registered redirect URI and `http://127.0.0.1:*`, because browsers apply `form-action` to the redirects after a form post (login → `/authorize` → the client).
  - `GET/POST /login?return_to=`:
    - `return_to` must be a same-origin path, else `/account`;
    - credentials tried: pbkdf2, then argon2id_legacy (Task 6 fills that branch; here it answers like a wrong password);
    - a credential with `needs_email_check` hands over to `/confirm-email` (Task 5).
  - `GET /logout` (no client): ends the session.
  - `GET /account`: name, email, verified or not.

- [ ] **Step 1: Write the failing tests:**
  - `a right password starts a session and goes to return_to`: 302 to `/authorize?...`, `Set-Cookie: vnlf_id=...; HttpOnly; Secure; SameSite=Lax; Path=/`.
  - `a wrong password says the same thing as an unknown account`: same status and same body text.
  - `return_to to another site is ignored`: `return_to=https://evil.example/` → 302 `/account`.
  - `a form without the CSRF token is refused` (403).
  - `the 11th failed sign-in in 15 minutes is refused` (429, page says try again later).
  - `pages carry the CSP and refuse framing`
- [ ] **Step 2: Run `npx vitest run test/login.test.ts`.** Expected: FAIL.
- [ ] **Step 3: Implement.** Count failures in KV under keys `fail:acct:<sha256(normalized)>` and `fail:ip:<ipHash>`, each with a TTL of 900. Take the client IP from `CF-Connecting-IP`.
- [ ] **Step 4: Run.** Expected: PASS.
- [ ] **Step 5: Commit** `Sign in with a password; sessions, CSRF, limits`.

### Task 5: Register, confirm the email, forgot and reset

**Files:**
- Create: `src/lib/email.ts`, `src/store/emailTokens.ts`, `src/pages/register.ts`, `src/pages/verify.ts`, `src/pages/reset.ts`, `src/pages/confirmEmail.ts`
- Test: `test/register.test.ts`

**Interfaces:**
- Consumes: Tasks 3 and 4.
- Produces:
  - `sendEmail(env, { to, subject, text, html }): Promise<boolean>`: Resend. Without `RESEND_API_KEY` it logs only the purpose, so tests see the call through a stub.
  - `issueEmailToken(db, userId, purpose): Promise<string>` and `useEmailToken(db, token, purpose): Promise<string | null>` (the user id).
  - `/register`: create, send the confirmation link, sign in.
  - `/verify?token=`: `markEmailVerified`.
  - `/forgot`: always the same answer.
  - `/reset?token=`: `setPassword` and `markEmailVerified`, then sign in. A reset link proves the address.
  - `/confirm-email`: for a `needs_email_check` credential. Sends a `confirm` link; using it calls `markEmailVerified` and finishes the sign-in that was waiting (`return_to` kept in the token's row).

- [ ] **Step 1: Write the failing tests:**
  - `register signs in with email_verified false and sends one link`
  - `the link confirms the email once`: a second use answers "đã dùng"/"already used".
  - `forgot answers the same for a known and an unknown email`: only the known email is sent a message.
  - `a second email within 5 minutes is not sent`
  - `reset sets the password, confirms the email, and signs in`
  - `an expired reset link is refused` (31 min)
  - `a VNLF password on a merged account asks to confirm the email first, then signs in`
- [ ] **Step 2: Run `npx vitest run test/register.test.ts`.** Expected: FAIL.
- [ ] **Step 3: Implement.** Password rule: at least 8 characters, not equal to the email. Email texts in vi and en, plain text plus simple HTML.
- [ ] **Step 4: Run.** Expected: PASS.
- [ ] **Step 5: Commit** `Register, confirm email, reset password`.

### Task 6: VNLF Social passwords (legacy)

**Files:**
- Create: `src/legacy.ts`
- Modify: `src/pages/login.ts` (the argon2id branch)
- Test: `test/legacy.test.ts`

**Interfaces:**
- Consumes: Tasks 3–5.
- Produces: `checkLegacyPassword(env, legacyId: string, password: string): Promise<'ok' | 'wrong' | 'unreachable'>`.
  - Request: `POST {VNLF_SOCIAL_URL}/api/internal/vnlf-id/verify-password`, header `Authorization: Bearer {LEGACY_VERIFY_SECRET}`, JSON `{ legacy_id, password }`, timeout 5 s.
  - Answers: 200 `{ ok: boolean }`; anything else is `unreachable`.
  - On `ok`: `setPassword` keeps the password as pbkdf2. Keep `needs_email_check` if it was set; it is cleared only by Task 5's confirm step.

- [ ] **Step 1: Write the failing tests**, with `fetchMock`:
  - `a right VNLF password moves to pbkdf2 and signs in`: afterwards no `argon2id_legacy` row, and the next sign-in makes no request.
  - `a wrong VNLF password is a wrong password`
  - `VNLF Social down: the page offers the reset email, Google and Discord`: status 200, body contains the reset link to `/forgot`.
- [ ] **Step 2: Run `npx vitest run test/legacy.test.ts`.** Expected: FAIL.
- [ ] **Step 3: Implement.**
- [ ] **Step 4: Run.** Expected: PASS.
- [ ] **Step 5: Commit** `VNLF Social passwords: checked once by VNLF Social, then kept here`.

### Task 7: Google and Discord sign-in

**Files:**
- Create: `src/upstream/oauth.ts`, `src/upstream/google.ts`, `src/upstream/discord.ts`
- Test: `test/upstream.test.ts`

**Interfaces:**
- Consumes: Tasks 3–5.
- Produces:
  - `GET /login/google?return_to=` and `GET /login/discord?return_to=`: redirect to the provider with `state` and PKCE S256, kept in an HttpOnly cookie for 10 minutes.
  - `GET /callback/google` and `GET /callback/discord`.
  - Linking rules:
    1. Known identity: sign in, unless its `needs_email_check` → `/confirm-email`.
    2. Google with `email_verified`, address on an account: link it, then `markEmailVerified`.
    3. Discord with `verified`, address on an account without `needs_email_check`: link.
    4. Address unknown: new account, `email_verified` true, with the link.
    5. Otherwise: the page asks to sign in with the password first, then link from `/account`.
  - `/account` gets link and unlink buttons. Unlinking is refused when it is the last way to sign in.
  - Redirect URIs to register at Google and Discord: `{ISSUER}/callback/google`, `{ISSUER}/callback/discord`.

- [ ] **Step 1: Write the failing tests**, with `fetchMock` standing in for Google's token and userinfo endpoints and Discord's `/oauth2/token` and `/users/@me`:
  - `google links to the password account with the same email and confirms it`
  - `discord with an unverified email makes no link and asks to sign in`
  - `discord on a needs_email_check account makes no link`
  - `a new google user gets an account`
  - `a wrong state is refused` (400)
  - `the last way to sign in cannot be unlinked`
- [ ] **Step 2: Run `npx vitest run test/upstream.test.ts`.** Expected: FAIL.
- [ ] **Step 3: Implement.** Google's endpoints come from its discovery document, cached in KV for a day. Discord: `https://discord.com/oauth2/authorize`, `https://discord.com/api/oauth2/token`, `https://discord.com/api/users/@me`, scopes `identify email`.
- [ ] **Step 4: Run.** Expected: PASS.
- [ ] **Step 5: Commit** `Sign in with Google or Discord`.

### Task 8: Clients, authorize, token (codes), userinfo, discovery

**Files:**
- Create: `src/clients.ts`, `src/oidc/discovery.ts`, `src/oidc/authorize.ts`, `src/oidc/token.ts`, `src/oidc/userinfo.ts`, `src/store/codes.ts`
- Test: `test/oidc.test.ts`

**Interfaces:**
- Consumes: Tasks 2–4.
- Produces:
  - `clients(env): Client[]` per design §3.2. `Client = { id, kind: 'public' | 'confidential', redirects: string[], loopback: boolean, postLogout: string[] }`. Secrets come from `CLIENT_SECRETS`. `dev` exists only when `DEV_CLIENTS === '1'`.
  - `redirectAllowed(client, uri): boolean`, matching rules:
    - exact string match against `redirects`;
    - for `loopback` clients, a URL parse with `protocol === 'http:'`, `hostname === '127.0.0.1'`, no username or password, a numeric port 1024–65535, `pathname === '/callback'`, and no `search` or `hash`.
  - `GET /authorize`:
    - checks run before any redirect, and any failure is a page with `invalid_request` and **no redirect**;
    - signed out, or with `prompt=login`: `/login?return_to=<this url>`, with `ui_locales` (`vi` or `en`) choosing the language of the pages;
    - otherwise issues a code (`auth_time` from the session) → 302 `redirect_uri?code=&state=`.
  - `POST /token` with `grant_type=authorization_code`:
    - client authentication: basic or post for confidential clients, none for public ones;
    - the code must be unused, unexpired, issued to the same client and `redirect_uri`, and PKCE must verify;
    - answer: `{ access_token, id_token, token_type: 'Bearer', expires_in: 900, scope }`, plus `refresh_token` when `offline_access` (Task 9);
    - errors follow RFC 6749 (`invalid_grant`, `invalid_client`, `unsupported_grant_type`), with `Cache-Control: no-store`.
  - `GET /userinfo`: `sub`, `email`, `email_verified`, `name`, `preferred_username`.
  - `GET /.well-known/openid-configuration` and `GET /jwks.json`.

- [ ] **Step 1: Write the failing tests:**
  - `a full code flow with PKCE gives tokens whose id_token has the nonce`
  - `ui_locales=en shows the sign-in page in English`
  - `a code works once`: second use → `invalid_grant`.
  - `a wrong code_verifier is invalid_grant`
  - `plain PKCE is refused`
  - `redirect uri tricks never redirect`: the five URIs of Review Focus → status 400, no `Location` header.
  - `loopback any port works for the app center`: ports 1024 and 65535 pass; 80 and 70000 fail.
  - `a confidential client without its secret is invalid_client`
  - `signed out, authorize sends to login and back`
  - `discovery lists the endpoints and S256 only`
- [ ] **Step 2: Run `npx vitest run test/oidc.test.ts`.** Expected: FAIL.
- [ ] **Step 3: Implement.**
- [ ] **Step 4: Run.** Expected: PASS.
- [ ] **Step 5: Commit** `OpenID Connect: authorize, token, userinfo, discovery`.

### Task 9: Refresh tokens, revoke, logout

**Files:**
- Create: `src/store/refresh.ts`, `src/oidc/revoke.ts`, `src/oidc/logout.ts`
- Modify: `src/oidc/token.ts`
- Test: `test/refresh.test.ts`

**Interfaces:**
- Consumes: Task 8.
- Produces:
  - `issueRefresh(db, { client_id, user_id, scope, family_id? }): Promise<string>`
  - `rotateRefresh(db, token, client_id, now): Promise<{ user_id, scope, token } | 'invalid' | 'reused'>`, with a 30 s grace:
    - a token already rotated less than 30 s ago gets a new pair in the same family;
    - after 30 s the whole family is revoked and the answer is `'reused'`.
  - `POST /token` with `grant_type=refresh_token`: rotates, returns new access, id and refresh tokens; a disabled user is `invalid_grant`.
  - `POST /revoke`: RFC 7009, always 200.
  - `GET /logout?client_id=&post_logout_redirect_uri=&state=`:
    - ends the session;
    - redirects only to a registered `postLogout` URI, otherwise shows a "signed out" page.

- [ ] **Step 1: Write the failing tests:**
  - `refresh gives a new pair and the old one stops working after 30 s`
  - `two refreshes within 30 s both succeed`
  - `a reuse after 30 s revokes the chain`: the newest token is then invalid too.
  - `refresh is only issued with offline_access`
  - `revoke ends the chain`
  - `logout redirects only to registered uris`
- [ ] **Step 2: Run `npx vitest run test/refresh.test.ts`.** Expected: FAIL.
- [ ] **Step 3: Implement.** Time comes from an injectable `now()` so tests can move it.
- [ ] **Step 4: Run.** Expected: PASS.
- [ ] **Step 5: Commit** `Refresh tokens with rotation, revoke, logout`.

### Task 10: The import tool

**Files:**
- Create: `tools/import/merge.mjs`, `tools/import/run.mjs`, `tools/import/README.md`
- Test: `tools/import/merge.test.mjs` (Node `node:test`, run by `npm run test:tools`)

**Interfaces:**
- Produces: `merge({ apps: AppsUser[], vnlf: VnlfUser[], vnlfLinks: VnlfLink[], existing: Existing }): { users, credentials, identities, legacy, skipped }`.
  - `AppsUser = { id, email, password_hash, salt, display_name, email_verified: 0|1, created_at }`, from `wrangler d1 execute vnlf-db --remote --json --command "SELECT …"`.
  - `VnlfUser = { id, email_normalized, password_hash, status, username_normalized, display_name, created_at }`, from a `psql \copy` of users ⨝ profiles to CSV.
  - `VnlfLink = { provider, provider_user_id, user_id, email }`.
  - `existing` is what VNLF ID already holds (its `legacy_ids`, `users.email`), so a second run only adds.
- `run.mjs --apps apps.json --vnlf vnlf.csv --links links.csv --existing existing.json --out import.sql`:
  - prints counts only, never an email or a hash;
  - writes the SQL file with mode 0600;
  - the SQL uses `INSERT OR IGNORE` and is applied with `wrangler d1 execute vnlf-id-db --remote --file import.sql`.

- [ ] **Step 1: Write the failing tests** (merge rules of design §2.1, with fixtures in the test file):
  - `apps only keeps the hash and the verified flag`
  - `vnlf only gets a legacy credential and its links; verified only with google of the same email`
  - `both: one account; the vnlf password and discord link need an email check; a google link with the same email lifts it`
  - `pending deletion is skipped`
  - `a second run adds only the new vnlf users, and merges one whose email is already here with needs_email_check`
  - `username collisions keep the first and report the second in skipped`
- [ ] **Step 2: Run `npm run test:tools`.** Expected: FAIL.
- [ ] **Step 3: Implement.** Pure functions in `merge.mjs`; file reading and SQL writing in `run.mjs`. The CSV reader handles quotes and commas in names.
- [ ] **Step 4: Run.** Expected: PASS.
- [ ] **Step 5: Commit** `Import tool: merge the apps site and VNLF Social users`.

### Task 11: Daily backup

**Files:**
- Create: `src/backup.ts`
- Modify: `src/index.ts` (`scheduled`)
- Test: `test/backup.test.ts`

**Interfaces:**
- Produces: `backup(env, now: Date): Promise<string>`. It writes `backups/YYYY-MM-DD.json` (every table except `sessions`, `auth_codes`, `email_tokens`), deletes objects older than 30 days, and returns the key.

- [ ] **Step 1: Write the failing tests:**
  - `backup writes today's file with users and credentials, without sessions`
  - `backups older than 30 days are deleted`
- [ ] **Step 2: Run `npx vitest run test/backup.test.ts`.** Expected: FAIL.
- [ ] **Step 3: Implement.**
- [ ] **Step 4: Run.** Expected: PASS.
- [ ] **Step 5: Commit** `Daily backup to R2, 30 days kept`.

### Task 12: Deploy and smoke

**Files:**
- Create: `tools/smoke.mjs`, `docs/operations.md`

**Interfaces:**
- `tools/smoke.mjs --issuer https://id.vietnamlinuxfamily.net --email … --password-file …` runs the `caramos-app-center` flow end to end:
  - starts a loopback listener;
  - signs in through the form with CSRF, like a browser;
  - checks the code, the token, `/userinfo` and a refresh.
- It prints pass or fail per step, never the tokens.

- [ ] **Step 1: Create the Cloudflare resources** (D1, KV, R2 bucket private), apply `migrations/`, put the secrets:
  - `SIGNING_KEYS` piped from `gen-key.mjs`;
  - `IP_HASH_SALT` and `CLIENT_SECRETS` random;
  - `RESEND_API_KEY` copied from the apps Worker's source without printing.
  - Google and Discord stay empty until the owner registers the redirect URIs; their buttons are hidden while unset.
- [ ] **Step 2: `npx wrangler deploy`.** Expected: `https://id.vietnamlinuxfamily.net/.well-known/openid-configuration` answers 200 with issuer `https://id.vietnamlinuxfamily.net`.
- [ ] **Step 3: Make a test account through `/register`** with an address the owner owns (ask). Run `node tools/smoke.mjs`. Expected: every step `ok`.
- [ ] **Step 4: Write `docs/operations.md`:** resources, secrets (names only), key rotation, import steps, restore from a backup, quotas.
- [ ] **Step 5: Commit** `Deploy, smoke test, operations notes`.

The import against the real lists waits for Phase D, because the VNLF Social export needs its database. The apps list can be imported earlier, at Phase B.
