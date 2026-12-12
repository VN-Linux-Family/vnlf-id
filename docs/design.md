# VNLF ID: one account for every VNLF service

Status: design, 2026-12-12. Owner decisions: memory `vnlf-sso-plan.md` (12/12).

## 1. Why

Two account systems grew apart:

| | VNLF Social (vietnamlinuxfamily.net) | Apps site (apps.vietnamlinuxfamily.net) |
|---|---|---|
| Stack | Elysia + Postgres on the owner's machine (Cloudflare Tunnel) | Hono Worker + D1 (Cloudflare) |
| Sign-in | email or username + password (argon2id, `Bun.password`), Google OIDC, Discord | email + password (PBKDF2-SHA256, 100 000 rounds, hex salt and hash) |
| Email verified | never asked | asked before suggesting or backing up |
| Session | opaque token, host-only cookie `vnlf_session` | 7-day HS256 JWT (Bearer) |

The CaramOS App Center now signs in to the apps site (suggest an app, online backups). Shipping that would give
people a third place to make an account. VNLF Social costs money to run and may go offline one day; Cloudflare's free
quota does not. So (owner, 12/12):

- **VNLF ID** is a new service at `https://id.vietnamlinuxfamily.net`: a Cloudflare Worker with its own D1 database.
- It holds the one list of accounts, made by merging both lists.
- Every service signs in through it with OpenID Connect: the apps site, the App Center, VNLF Social.
- It must keep working when VNLF Social is gone.

## 2. Accounts

One row per person, keyed by a new id (`sub`, a UUID). A person signs in with any of:

- **Email or username + password.** Usernames come from VNLF Social and stay unique.
- **Google:** OIDC, `email_verified` must be true.
- **Discord:** OAuth2, `identify email` scopes.

Each service keeps its own roles, bans and data. VNLF ID only says who the person is.

### 2.1 Merging the two lists (one-time import)

Emails are trimmed and lowercased on both sides, the rule both sites already use. For each email:

- Apps user only: the account, its PBKDF2 credential as is, `email_verified` as the apps site had it.
- VNLF user only: the account, its argon2id hash as a **legacy credential**, its Google/Discord links,
  `email_verified` = true only if a Google link has this email.
- Both:
  - one account with the credentials and links of both;
  - **a VNLF password or Discord link on a merged account is marked `needs_email_check`**, unless a Google link
    with this email proves the VNLF side. The first sign-in with such a way sends a link to the account's email,
    and only opening it **in the same browser** clears the mark, for that one way only. Confirming the email
    another way (registration link, password reset) does not clear it: the mailbox owner and the person who
    holds the VNLF password may be different people.
  - The same rule holds the other way: an apps password whose apps email was never confirmed also needs the
    check on a merged account (someone may have registered on the apps site with another person's address).
  - When a later import merges into an account that is already in VNLF ID and whose email nobody has proven
    (an apps password imported alone earlier, or a VNLF ID registration), that account's own ways get the
    check too, whichever side arrives second. Its sessions end and its refresh tokens are revoked before
    anything merges in, and the merge does not set its `email_verified`: a proof on the merging side belongs
    to that side's ways. Otherwise someone who registered another person's address could keep using a
    session and receive that person's old ids (`legacy_id`), and with them the old site accounts and roles.
  - The apps password and the VNLF password both keep working (one credential per origin).
  - Reason: VNLF Social never checked emails. Someone could have registered there with another person's address,
    then reach that person's apps-site account through the merge.
- VNLF users waiting for deletion (`PENDING_DELETION`) are not imported.
- The same worry applies to accounts made in VNLF ID: someone may register another person's address before
  its owner does. So:
  - the registration link confirms the email only for someone signed in to that account;
  - Google or Discord can be linked from the account page only once the email is confirmed;
  - signing in with Google or Discord whose email the provider has confirmed goes into the account with that
    email and links it, with no password asked first (owner 2026-12-12). If that account's email was not
    confirmed yet, the provider's proof confirms it, every earlier session ends (back-channel logout too),
    and its password and other links need one email check before they work again. A provider email that is
    not confirmed still asks to sign in with the password first;
  - a password reset (which proves the mailbox) removes the links of an account nobody had confirmed, and
    signs out every browser and app.
- Both sides keep a map from their old ids to `sub` (`legacy_ids`), so each service finds its own user row.

### 2.2 Legacy passwords

argon2id with 64 MiB per check does not fit the Workers free plan (10 ms CPU, 128 MB). So:

- The first sign-in with a legacy password asks VNLF Social to check it:
  `POST https://vietnamlinuxfamily.net/api/internal/vnlf-id/verify-password`, body `{ legacy_id, password }`,
  `Authorization: Bearer <token>`. The token is an ES256 JWT signed with the OIDC key: `typ`
  `vnlf-verify+jwt`, `aud` the endpoint URL, `sub` the VNLF user id, a `jti`, 60 s. VNLF Social checks it
  against `https://id.vietnamlinuxfamily.net/jwks.json` (and the `jti` once), so no secret is shared.
  The answer is `{ "ok": true | false }`.
- If VNLF Social says yes, VNLF ID stores a PBKDF2 credential and deletes the legacy hash.
- If VNLF Social cannot be reached, the page says the old password must be reset, and offers the reset email,
  Google and Discord.

### 2.3 New accounts

- Registration asks for an email, a display name and a password (at least 8 characters, not the email).
- A confirmation link is sent. The account can sign in before confirming, but `email_verified` stays false until
  the link is used.
- Services decide what needs a confirmed email; the apps site already does.

## 3. OpenID Connect surface

| Endpoint | Notes |
|---|---|
| `GET /.well-known/openid-configuration` | discovery |
| `GET /jwks.json` | ES256 public keys: the current key and, during a rotation, the previous one |
| `GET /authorize` | `response_type=code` only. PKCE `S256` required for every client. `state` passed back, `nonce` into the id token, `prompt=login` honoured, `ui_locales` vi/en. Signed out: the sign-in page first, or straight to Google or Discord with `provider=google|discord` (the App Center's buttons), or account creation with `screen=register`. First-party clients: no consent page. |
| `POST /token` | `authorization_code` and `refresh_token` grants. Confidential clients use `client_secret_basic` or `client_secret_post`; the public client uses PKCE only. The `password` grant (RFC 6749 §4.3) only for clients with `passwordGrant`: the App Center, and VNLF Social, whose server sends on what its Flutter app's password box gets (owner, 2026-12-12). `username` (email or username), `password`, `scope` with `openid`. Same checks and counters as the web form (10 tries in 15 minutes, a right password takes its own try back); for a confidential client only the account's counter, since every try comes from the client's one server and the client limits each user's address itself. Answers: `invalid_grant` (wrong or unknown), `too_many_attempts` 429, `temporarily_unavailable` 503 (VNLF Social cannot check an old password), `interaction_required` (an email to confirm first: the App Center opens the browser flow). |
| `POST /api/resend-verify` | Bearer access token (any client). Sends the confirmation email again in `?lang=`, one every 5 minutes; answers `{email_verified, sent}`. For the App Center, which signs in without a browser. |
| `GET /userinfo` | Bearer access token |
| `POST /revoke` | refresh tokens (RFC 7009) |
| `GET /logout` | ends the VNLF ID session; `post_logout_redirect_uri` must be registered for the client |
| Back-channel logout (sent) | OpenID Connect Back-Channel Logout 1.0, to clients with `backchannelLogout` (VNLF Social). When a password changes or is reset, the account is deleted, or the person signs out everywhere, VNLF ID POSTs `logout_token` (ES256, `typ: logout+jwt`, `aud` the client, `sub`, `jti`, `events`, `reason` = `password`/`deleted`/`signout`, 120 s) and the client ends its sessions of that account. Best effort, 5 s timeout: a client that is down never stops the change. Discovery: `backchannel_logout_supported: true`, `backchannel_logout_session_supported: false`. |

### 3.1 Tokens

| Token | Form | Lifetime |
|---|---|---|
| Authorization code | opaque, hashed in D1, single use | 60 s |
| Access token | ES256 JWT: `iss`, `sub`, `aud`=client id, `exp`, `iat`, `scope`, `email`, `email_verified` | 15 min |
| ID token | ES256 JWT: `iss`, `sub`, `aud`, `exp`, `iat`, `nonce`, `auth_time`, `email`, `email_verified`, `name`, `preferred_username` | 15 min |
| Refresh token | opaque, hashed. A new one is issued at each use; reusing an old one revokes the whole chain. Only with scope `offline_access`. | 30 days from the last use |
| VNLF ID session | cookie `vnlf_id`, host-only, `HttpOnly; Secure; SameSite=Lax`, opaque, hashed | 30 days |

Services check access tokens themselves with the JWKS (cached), so they make no call per request.

### 3.2 Clients (in code, not in the database)

| client_id | Kind | Redirect URIs |
|---|---|---|
| `apps-site` | confidential | `https://apps-api.vietnamlinuxfamily.net/api/auth/vnlf/callback` |
| `caramos-app-center` | public, native | `http://127.0.0.1:{any port}/callback` (RFC 8252 loopback) |
| `vnlf-social` | confidential | `https://vietnamlinuxfamily.net/api/v1/auth/vnlf/callback` |
| `dev` | confidential, only when `DEV_CLIENTS=1` | `http://127.0.0.1:{any port}/callback`, `http://localhost:{any port}/callback` |

## 4. Pages

Server-rendered HTML from the Worker, Vietnamese by default; English when `ui_locales`, a `?lang=` link or the
footer switch (remembered in a cookie) asks for it. Browsers' `Accept-Language` is not used: many people here run an
English browser but want Vietnamese pages.
Plain and calm, VNLF logo, no "AI look" (CaramOS DESIGN.md rules). No JavaScript needed to sign in.

Pages:
- `/login`: email or username, password; Google and Discord buttons; links to register and forgot.
- `/register`
- `/verify?token=`: confirms the email.
- `/forgot`, `/reset?token=`
- `/confirm-email`: the step for `needs_email_check`.
- `/account`: name, linked Google/Discord, send the confirmation link again, sign out everywhere (every
  browser session and every app's refresh token).
  - Change the display name (same rule as registration: 1-64 characters).
  - Change the password: needs the current one (10 checks per 15 minutes per account); every other
    session and refresh token ends. An account without a password gets the reset link instead.
  - Delete the account: the email typed again, plus the password if it has one. The row goes and every
    table follows it (ON DELETE CASCADE). The apps row keeps its old `vnlf_sub`; joining it to a new
    account later is done by hand.
- `/login` and `/register` name the app when `return_to` is an `/authorize` request of a known client
  ("Đăng nhập để tiếp tục vào trang ứng dụng VNLF.").

## 5. Security requirements

- **Sign-in rules:**
  - PKCE S256 on every authorization request; `plain` refused.
  - Exact redirect URI match. The loopback rule matches scheme, host `127.0.0.1`, path `/callback`, and any port.
- **Abuse limits and data:**
  - CSRF token on every form (double-submit, bound to a pre-session cookie).
  - Every cookie is `__Host-` prefixed (Secure, `Path=/`, no `Domain`), so no other `*.vietnamlinuxfamily.net`
    host can plant one. A Google/Discord link flow is bound to the hash of the session that started it.
  - Rate limits in D1, counted with one atomic upsert per attempt *before* the password check (parallel
    guesses cannot slip past, and never reach VNLF Social's argon2id); a right password takes its count back:
    - 10 failed sign-ins per 15 minutes per account and per IP;
    - 5 registrations per hour per IP;
    - one email per 5 minutes per account and purpose.
  - Secrets compared in constant time.
  - Tokens and codes stored only as SHA-256.
  - Passwords never logged.
  - No account enumeration: forgot-password always answers the same way, and sign-in errors are generic.
- **Browser headers:**
  - `Content-Security-Policy: default-src 'self'; frame-ancestors 'none'; form-action 'self' https:`
    (the form-action list includes the registered redirect hosts).
  - `Referrer-Policy: no-referrer` on pages that carry tokens.
- **Signing keys:**
  - The private key is a Worker secret (JWK) and never leaves it.
  - Rotation: add a new key, publish both, sign with the new one, drop the old one after 15 minutes.

## 6. Running it

- **Cloudflare resources:**
  - Worker `vnlf-id` on the custom domain `id.vietnamlinuxfamily.net`;
  - D1 `vnlf-id-db`;
  - KV `vnlf-id-limits` (Google discovery cache only; the counters live in D1);
  - R2 bucket `vnlf-id-backups` (private).
- **Secrets:** `SIGNING_KEYS` (JSON list of private JWKs, newest first), `RESEND_API_KEY`, `GOOGLE_CLIENT_ID`,
  `GOOGLE_CLIENT_SECRET`, `DISCORD_CLIENT_ID`, `DISCORD_CLIENT_SECRET`, `CLIENT_SECRETS` (JSON: client id to secret),
  `IP_HASH_SALT`.
- **Email:** Resend, from `VNLF <noreply@vietnamlinuxfamily.net>`, as the apps site.
- **Backups:**
  - D1 Time Travel covers the last days.
  - A daily cron writes every table as JSON to R2 and keeps 30 days.
  - The backup holds password hashes, so the bucket is private.
- **Quota:** a sign-in is a few D1 reads and writes; well inside the free plan for this community's size.

## 7. Phases (one plan each)

- **A. VNLF ID core:** the service, pages, OIDC, Google/Discord, the import tool, backups, deployment.
  The legacy check calls VNLF Social and handles "unreachable" (part D adds the endpoint).
- **B. Apps site:**
  - "Đăng nhập bằng tài khoản VNLF": the backend is a confidential client, maps `sub` to its user row, and
    issues its JWT as today.
  - The API also accepts VNLF ID access tokens for `caramos-app-center`.
  - Its own registration closes.
- **C. App Center:** the owner chose (2026-12-12) a password box in the App Center's own window, sent with the
  `password` grant, plus Google and Discord buttons that open the browser (loopback + PKCE, `provider=`). An
  account with an email to confirm first also goes through the browser. It keeps the refresh token (0600) and
  calls the apps API with VNLF ID access tokens. Then the App Center release.
- **D. VNLF Social:**
  - it gets the verify-password endpoint and becomes a confidential client mapping `sub` through `legacy_ids`;
  - its own password, Google and Discord sign-in move to VNLF ID;
  - deployed by me (owner allowed, 12/12).
