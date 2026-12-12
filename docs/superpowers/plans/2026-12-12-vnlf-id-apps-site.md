# VNLF ID phase B (apps site) Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** The apps site signs people in through VNLF ID, its API accepts VNLF ID access tokens from App Center, and its own registration and password sign-in close.

**Architecture:**
- **VNLF ID:** gains a per-client `legacy_id` claim, so the apps API finds its own user row from `legacy_ids`.
- **Apps backend** (Hono Worker, D1 `vnlf-db`):
  - becomes the confidential client `apps-site`;
  - maps `sub` to `users.vnlf_sub`;
  - keeps issuing its own HS256 JWT to the website.
- **Apps middleware:** also verifies ES256 access tokens whose audience is `caramos-app-center`.
- **Frontend:** sends sign-in, registration and password pages to VNLF ID.

**Tech Stack:**
- VNLF ID: Hono 4, jose 6, Workers vitest.
- Apps backend: Hono 4, `jose` ^6.3 (new), `node --test` on `.ts`.
- Apps frontend: React + Vite.

**Spec:** `docs/design.md` §3 and §7 B (this repo). The apps repo is `VN-Linux-Family/apps-vietnamlinuxfamily`.

## Global Constraints

- **Issuer and redirect:**
  - Issuer `https://id.vietnamlinuxfamily.net`.
  - Client `apps-site` (confidential, `client_secret_basic`).
  - Redirect `https://apps-api.vietnamlinuxfamily.net/api/auth/vnlf/callback`.
- **Scopes and PKCE:**
  - The website asks for `openid email profile`.
  - PKCE S256 and a `nonce` on every request.
- **Token checks:**
  - Access tokens accepted by the apps API: `typ` `at+jwt`, `aud` `caramos-app-center`, `iss` = issuer, ES256, from `/jwks.json`.
  - ID tokens: `aud` `apps-site`, `nonce` must match.
- **Linking a VNLF ID account to an apps row:**
  - by `vnlf_sub`, then by `legacy_id`;
  - then by email, only when both sides say the email is verified;
  - otherwise refuse when the email is taken;
  - otherwise create a row.
- **Closed apps endpoints answer 410** with `{ error, code: 'use_vnlf_id', url }`: `register`, `login`, `verify-email`, `forgot-password`, `reset-password`, `resend-verification`. `/me` and `/refresh` stay.
- **Website token hand-off:**
  - through the URL fragment: `${SITE_URL}/login/done#token=…&next=…`;
  - never in a query string or a log.
- **Apps state cookie:**
  - `__Host-vnlf_auth`: `HttpOnly; Secure; SameSite=Lax; Path=/`, 10 minutes, single use.
  - Holds state, nonce, verifier and next.
- **Secrets:** none printed. `VNLF_CLIENT_SECRET` comes from `~/.config/vnlf-id/secrets.json` (`CLIENT_SECRETS["apps-site"]`).
- **Live order:**
  1. The live import and the apps deploy (Task 7) wait for the owner's OK.
  2. They also wait until VNLF ID can send mail (`RESEND_API_KEY` set).
  3. Then: import first, apps deploy second.

## Review Focus

1. **An apps account registered after the import**, with an unverified apps email, meets a VNLF ID account with the same email. There must be no link. Sign-in shows "this email is already used on the apps site; contact us". It must not crash.
2. **The callback opened twice** (browser back, refresh): the second code exchange fails. The person goes back to `/login?error=vnlf`, never to a 500.
3. **An admin or moderator** signs in through VNLF ID and keeps the role of the apps row they map to.
4. **Wrong token types:**
   - an id_token, or an access token for `apps-site`, sent as `Bearer` to the apps API gets 401;
   - an old HS256 apps token keeps working until it expires.
5. **VNLF ID down** (JWKS fetch fails): App Center calls get 401 JSON, not 500. Website sign-in shows an error page link back to `/login`.

---

### Task 1: VNLF ID: `legacy_id` claim and dev callback path

**Files:**
- Modify: `src/clients.ts`, `src/oidc/tokens.ts`, `src/store/users.ts` (`legacyIdOf(db, userId, source)`)
- Test: `test/oidc.test.ts`

**Interfaces:**
- Produces:
  - `Client.legacySource?: 'apps' | 'vnlf'`. Values: `apps-site` → `apps`, `caramos-app-center` → `apps`, `vnlf-social` → `vnlf`.
  - The id token and the access token carry `legacy_id` (a string) when the client has a source and the user has a row there.
  - The `dev` client also accepts the loopback path `/api/auth/vnlf/callback`.

- [ ] **Step 1: Failing tests**
  - `apps-site id token carries the apps legacy_id`: a user with `legacy_ids(apps,'a-77')` signs in for `apps-site`. Then `id_token.legacy_id === 'a-77'`.
  - `App Center access token carries the apps legacy_id`: same user, `caramos-app-center`. Then `access_token.legacy_id === 'a-77'`.
  - `no legacy row, no claim`: the claim is absent.
  - `dev client accepts the apps callback path`: `http://127.0.0.1:8787/api/auth/vnlf/callback` with `DEV_CLIENTS=1` gives 302 with a code. `/api/x` gives 400.
- [ ] **Step 2:** `npx vitest run test/oidc.test.ts`. Expected: the 4 new tests FAIL.
- [ ] **Step 3:** Implement. The claim is looked up once per token issue.
- [ ] **Step 4:** `npx vitest run && npm run typecheck`. Expected: all pass.
- [ ] **Step 5:** Commit "legacy_id claim per client; dev client accepts the apps callback path". Open a PR and merge it after local checks. Deploy with `npx wrangler deploy`.

### Task 2: Apps backend: VNLF ID library (pure, tested)

**Files:**
- Create: `backend/src/lib/vnlfId.ts`, `backend/src/lib/vnlfId.test.ts`, `backend/migrations/0009_vnlf_sub.sql`
- Modify: `backend/package.json` (add `jose`), `backend/src/types.ts` (Env vars), `backend/schema.sql` (column)

**Interfaces:**
- Produces:
  - `type VnlfClaims = { sub: string; email?: string; email_verified?: boolean; name?: string; legacy_id?: string }`
  - `type Found = { bySub: Row | null; byLegacy: Row | null; byEmail: Row | null }`, where `Row = { id: string; email_verified: number; vnlf_sub: string | null }`
  - `planUserLink(claims: VnlfClaims, found: Found): { use: string } | { link: string } | { create: true } | { refuse: 'email_unproven' | 'conflict' }`
  - `verifyVnlfToken(token: string, opts: { issuer: string; audience: string; typ?: 'at+jwt'; nonce?: string; jwks: JWTVerifyGetKey }): Promise<VnlfClaims | null>`
  - `jwksFor(issuer: string): JWTVerifyGetKey`, a `createRemoteJWKSet` cached per issuer in module scope.
  - `pkcePair(): Promise<{ verifier: string; challenge: string }>`
- Migration `0009_vnlf_sub.sql`: `ALTER TABLE users ADD COLUMN vnlf_sub TEXT;` and `CREATE UNIQUE INDEX idx_users_vnlf_sub ON users(vnlf_sub) WHERE vnlf_sub IS NOT NULL;`
- Env additions: `VNLF_ISSUER`, `VNLF_CLIENT_ID`, `VNLF_CLIENT_SECRET`, `SITE_URL`, `API_URL`.

- [ ] **Step 1: Failing tests in `vnlfId.test.ts`**
  - `planUserLink`:
    - bySub → `{use}`;
    - byLegacy with `vnlf_sub` null → `{link}`;
    - byLegacy with another sub → `{refuse:'conflict'}`;
    - byEmail with both verified → `{link}`;
    - byEmail with the apps side unverified → `{refuse:'email_unproven'}` (Review Focus 1);
    - byEmail with the claims unverified → `{refuse:'email_unproven'}`;
    - nothing found → `{create:true}`.
  - `verifyVnlfToken`, with a key made in the test and `createLocalJWKSet`:
    - a good access token → claims;
    - an id_token (`typ` JWT) checked as an access token → null;
    - `aud` `apps-site` checked for `caramos-app-center` → null;
    - an HS256 token → null;
    - wrong `nonce` → null;
    - expired → null;
    - a JWKS that throws → null, not a throw (Review Focus 4, 5).
- [ ] **Step 2:** `cd backend && npm test`. Expected: FAIL, module missing.
- [ ] **Step 3:** Implement with `jose.jwtVerify(token, jwks, { issuer, audience, algorithms: ['ES256'], typ })`, then a separate nonce check. Every error gives null.
- [ ] **Step 4:** `npm test`. Expected: all pass.
- [ ] **Step 5:** Commit.

### Task 3: Apps backend: sign-in routes

**Files:**
- Create: `backend/src/routes/vnlfAuth.ts`, `backend/src/lib/vnlfUsers.ts`
- Modify: `backend/src/index.ts` (mount at `/api/auth/vnlf`), `backend/wrangler.json` (vars `VNLF_ISSUER`, `VNLF_CLIENT_ID` = `apps-site`, `SITE_URL` = `https://apps.vietnamlinuxfamily.net`, `API_URL` = `https://apps-api.vietnamlinuxfamily.net`)

**Interfaces:**
- Consumes: Task 2.
- Produces:
  - `userForClaims(db: D1Database, claims: VnlfClaims): Promise<{ user: User } | { refuse: string }>` in `vnlfUsers.ts`:
    - runs the three lookups and `planUserLink`;
    - on `link`, sets `vnlf_sub`;
    - on `create`, inserts with `password_hash=''`, `salt=''`, `display_name = name || email local part`, `email_verified` from the claims;
    - always lifts `email_verified` to 1 when the claims say verified.
  - `GET /api/auth/vnlf/start?next=/path`:
    - sets `__Host-vnlf_auth`;
    - 302 to `${VNLF_ISSUER}/authorize`, with `ui_locales=vi`;
    - `next` passes the frontend `safeNext` rule: a path starting with one `/`.
  - `GET /api/auth/vnlf/callback`:
    - checks the state;
    - exchanges the code with Basic auth;
    - verifies the id_token (aud = `VNLF_CLIENT_ID`, nonce);
    - calls `userForClaims`, signs the apps JWT as `/login` does;
    - 302 to `${SITE_URL}/login/done#token=…&next=…`.
    - On any failure: 302 to `${SITE_URL}/login?error=vnlf` (or `error=email_unproven`). The cookie is deleted either way.

- [ ] **Step 1:** Failing tests for the pure helpers this task adds to `vnlfId.ts`:
  - `authorizeUrl(opts)` holds `response_type=code`, `client_id`, `redirect_uri` = `${API_URL}/api/auth/vnlf/callback`, `scope=openid email profile`, `code_challenge_method=S256`, `state`, `nonce`;
  - `safeNext('//evil.example')` → `/`, `safeNext('/app/zalo')` → `/app/zalo`.
- [ ] **Step 2:** `npm test`. Expected: FAIL.
- [ ] **Step 3:** Implement the helpers, `vnlfUsers.ts` and the routes.
- [ ] **Step 4:** `npm test && npx wrangler deploy --dry-run`. Expected: pass, bundle builds.
- [ ] **Step 5:** Commit.

### Task 4: Apps backend: accept App Center access tokens; close old endpoints

**Files:**
- Modify: `backend/src/middleware/auth.ts`, `backend/src/routes/auth.ts`

**Interfaces:**
- Consumes: `verifyVnlfToken`, `jwksFor`, `userForClaims`.
- Produces:
  - `requireAuth` and `optionalAuth` try HS256 first.
  - Otherwise, when the token header says ES256, they verify with `audience: 'caramos-app-center'`, `typ: 'at+jwt'`, map through `userForClaims` and set `user` (`sub` = apps user id, `email`, `role`, `display_name`).
  - A refused or invalid token gives 401 JSON.
  - The 6 closed endpoints answer 410 (Global Constraints).

- [ ] **Step 1:** Failing test in `vnlfId.test.ts`:
  - `tokenKind(token)` returns `'apps'` for an HS256 header, `'vnlf'` for ES256, `null` for garbage.
  - This is the pure piece the middleware branches on.
- [ ] **Step 2:** `npm test`. Expected: FAIL.
- [ ] **Step 3:** Implement `tokenKind`, the middleware branch and the 410 answers.
- [ ] **Step 4:** `npm test && npx wrangler deploy --dry-run`.
- [ ] **Step 5:** Commit.

### Task 5: Frontend: sign in through VNLF ID

**Files:**
- Create: `frontend/src/pages/LoginDone.jsx`
- Modify:
  - `frontend/src/pages/Login.jsx`: one button "Đăng nhập bằng tài khoản VNLF", plus a short line that apps-site accounts still work there;
  - `frontend/src/pages/Register.jsx`, `ForgotPassword.jsx`, `ResetPassword.jsx`, `VerifyEmail.jsx`: a short page with a link to the matching VNLF ID page (`/register`, `/forgot`, `/account`);
  - `frontend/src/App.jsx`: route `/login/done`;
  - `frontend/src/lib/api.js`: `vnlfStartUrl(next)`;
  - the i18n strings (vi first, en);
  - the Profile page: a link "Quản lý tài khoản VNLF" to `${VNLF_ISSUER}/account`.

**Interfaces:**
- Consumes:
  - `GET /api/auth/vnlf/start`;
  - the fragment `#token=&next=`;
  - `GET /api/auth/me`.
- Produces: `LoginDone`. It:
  1. reads the fragment and clears it with `history.replaceState`;
  2. calls `api.me` with the token;
  3. calls `login(user, token)`;
  4. navigates to `safeNext(next)`.
  - The `error` query on `/login` shows a message: `vnlf` → "Chưa đăng nhập được, thử lại"; `email_unproven` → the Review Focus 1 text.

- [ ] **Step 1:** `cd frontend && npx vite build`. Expected: builds (baseline).
- [ ] **Step 2:** Implement.
- [ ] **Step 3:** `npx vite build`. Expected: builds, no new warnings.
- [ ] **Step 4:** Commit.

### Task 6: Local rehearsal, end to end

**Files:**
- Modify: `backend/.dev.vars` (local only, never committed):
  - `VNLF_ISSUER=http://127.0.0.1:8788`, `VNLF_CLIENT_ID=dev`, `VNLF_CLIENT_SECRET` = the local dev secret;
  - `SITE_URL=http://localhost:5173`, `API_URL=http://localhost:8787`.

- [ ] **Step 1:** Run local VNLF ID with `DEV_CLIENTS=1`.
  - Apply migration 0009 to local `vnlf-db`.
  - Import the local apps users with `tools/import/run.mjs` into local `vnlf-id-db`.
- [ ] **Step 2:** With Playwright:
  1. Open `/login`, press the VNLF button, sign in at local VNLF ID with a local apps user's password.
  2. Expect: back on `/login/done`, then the home page signed in, same `role`.
  3. Repeat as the admin test user (Review Focus 3).
- [ ] **Step 3:** Reload the callback URL: expect `/login?error=vnlf` (Review Focus 2).
- [ ] **Step 4:** Get a `caramos-app-center` access token from local VNLF ID with `tools/smoke.mjs`-style steps.
  - Call local `GET /api/auth/me` with it: expect 200 and the mapped apps user.
  - Call with the id_token: expect 401.
- [ ] **Step 5:** Stop local VNLF ID, then call again: expect 401 JSON (Review Focus 5). Take the screenshots for the PR.
- [ ] **Step 6:** Open the apps PR with the screenshots. Merge it after local checks (the repo has no CI).

### Task 7: Go live (owner OK and the Resend key first)

Order matters: between the export and the apps deploy, people can still register or change a password on the
apps site. Keep that window short and import again right after the deploy.

- [ ] **Step 1: VNLF ID side.**
  - Delete the live smoke account (the owner's address, made 12/12 with a generated password). Then the
    owner's apps row imports as a fresh account with the owner's apps password, not into an unconfirmed one.
  - Confirm `RESEND_API_KEY` works: one registration mail arrives.
- [ ] **Step 2: First import.**
  - Export the live apps users to a 600 file (`tools/import/README.md` step 1), and what VNLF ID holds (step 3).
  - Run `run.mjs` (counts only), apply `import.sql` to `vnlf-id-db --remote`, delete the files.
- [ ] **Step 3: Apps database.**
  - List the live `users` columns and tables first.
  - Apply only the migrations not yet there (0006 and 0008 are `ALTER`s that fail on a second run), ending with 0009.
  - Never `npm run db:migrate`: it runs `schema.sql` on the live database.
- [ ] **Step 4: Apps deploy.**
  - Read the live worker's variables. `wrangler.json` now has a `vars` block; keep `R2_PUBLIC_URL` (move it
    into `vars` if it is a plain variable).
  - Set the secret `VNLF_CLIENT_SECRET` through `--secrets-file`, from `~/.config/vnlf-id/secrets.json`.
  - Merge #17, deploy the backend, then the frontend.
- [ ] **Step 5: Second import, right away.** Same as step 2. It adds people who registered between the export and
  the deploy (inserts skip what is there). A password changed in that window is lost: they reset it at VNLF ID.
- [ ] **Step 6: Live check.**
  - Sign in on the website with a test account.
  - `/api/auth/login` answers 410.
  - An old site token still works.
  - An App Center token works on `/api/auth/me`.
  - The apps worker can reach `id.vietnamlinuxfamily.net` (same zone; if not, add a service binding).
