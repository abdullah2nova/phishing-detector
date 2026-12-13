# Authentication

How Phishing Guard knows who is calling: accounts, passwords, sessions, CSRF
protection, password reset and email confirmation.

Related: [AUTHORIZATION.md](AUTHORIZATION.md) (roles and data isolation) ·
[SECURITY.md](SECURITY.md) (threat model and residual risks) ·
[ACCOUNT_OPERATIONS.md](ACCOUNT_OPERATIONS.md) (operator runbook).

## 1. Two modes

| Mode | When | What it means |
|---|---|---|
| **Local workspace** | `AUTH_ENABLED=false`, or unset with the in-memory history backend | No accounts. One analyst on their own machine, exactly as before accounts existed. `/api/auth/*` answers 404, except `GET /api/auth/session`, which reports `{"auth_enabled": false}` |
| **Accounts** | `AUTH_ENABLED=true`, or unset with PostgreSQL configured | Every analysis, history and statistics endpoint requires a signed-in user |

Accounts need PostgreSQL, because users, sessions and tokens live there.
Startup fails with a clear message if `AUTH_ENABLED=true` is combined with the
in-memory backend. In production, history endpoints can only be enabled
together with accounts.

## 2. Where the code lives

| File | Responsibility |
|---|---|
| `app/auth/passwords.py` | Argon2id hashing, rehash checks, password policy |
| `app/auth/tokens.py` | Random tokens, SHA-256 digests, CSRF token derivation |
| `app/auth/sessions.py` | Server-side session store: create, resolve, touch, revoke |
| `app/auth/accounts.py` | Registration, sign-in, lockout, reset, verification, profile, password change |
| `app/auth/policy.py` | Per-endpoint access policy, Origin and CSRF checks, the session cookie |
| `app/auth/runtime.py` | Lazily resolved current principal; cookie set/clear helpers |
| `app/auth/mail.py` | Email adapters (`none`, `file`, `smtp`) and message templates |
| `app/routes/auth_routes.py` | `/api/auth/*` endpoints |
| `app/routes/account_routes.py` | `/api/account/*` (your own profile, password, sessions) |
| `app/db/account_models.py` | `users`, `user_sessions`, `account_tokens`, `audit_events`, `system_settings` |

## 3. Registration

`POST /api/auth/register` with `{"email", "password", "display_name"?}`.

- **Lowest privilege, always.** New accounts get the `user` role. The payload
  is checked against an allow-list of fields, so `"role": "admin"` is
  rejected as an unexpected field instead of being quietly ignored. The
  `users.role` column also defaults to `user` in the database.
- **Email** is trimmed, lower-cased and shape-checked (≤ 254 characters).
  Uniqueness is enforced by a unique constraint, so two simultaneous sign-ups
  cannot both win.
- **Password policy** (see section 4) is checked before anything is stored.
- **Rate limit:** `AUTH_REGISTER_RATE_LIMIT` requests per minute per client IP.
- **Closed registration:** administrators can turn self-registration off
  (`registration_open`, see ACCOUNT_OPERATIONS.md). The endpoint then answers
  `403 REGISTRATION_CLOSED`.

What happens next depends on whether email is configured:

| Email provider | New address | Address already registered |
|---|---|---|
| Configured | `202 {"status": "check_email"}`. A confirmation link is emailed | The same `202`. The existing owner gets an "you already have an account" email with sign-in and reset links |
| `none` | `201`, signed in immediately | `409 EMAIL_UNAVAILABLE` |

With email configured the response never reveals whether an address is
registered. Without email there is no channel for a private answer, so a
duplicate address returns 409. That is a documented residual risk (see
SECURITY.md), limited by the per-IP rate limit.

`REQUIRE_EMAIL_VERIFICATION=true` (only valid with an email provider) blocks
sign-in until the address is confirmed.

## 4. Passwords

**Hashing.** Argon2id via `argon2-cffi` (the maintained reference binding):
16-byte random salt, 32-byte hash, encoded in the standard PHC string format.
Input is NFKC-normalized first, so the same visible password always hashes
the same. The database refuses anything that isn't an Argon2id hash (CHECK
`password_hash LIKE '$argon2id$%'`).

| Setting | Default | Production floor |
|---|---|---|
| `ARGON2_TIME_COST` | 3 | 2 |
| `ARGON2_MEMORY_COST_KIB` | 65536 (64 MiB) | 19456 (19 MiB, the OWASP minimum) |
| `ARGON2_PARALLELISM` | 4 | — |

Production refuses to start below the floor. **Rehash on sign-in:** when the
parameters are raised, each user's hash is upgraded the next time they sign in
successfully (the audit entry records `hash_upgraded: true`).

**Policy** (`password_problem` in `passwords.py`). Length beats complexity
rules:

- At least `PASSWORD_MIN_LENGTH` characters (default 12, minimum 8), at most
  256. Characters are counted as code points, so Arabic and other scripts are
  welcome.
- Not on the built-in list of very common passwords.
- At least 5 distinct characters (`aaaaaaaaaaaa` fails).
- Must not contain the email's local part (4+ characters).

Passwords are never logged, never returned, and never stored anywhere but the
hash column.

## 5. Signing in

`POST /api/auth/login` with `{"email", "password"}`.

- **One answer for every failure.** Unknown email, wrong password, and an
  account that is currently locked all get `401 INVALID_CREDENTIALS`, "Email
  or password is incorrect." When the email is unknown, a password hash is still
  computed against a decoy, so timing does not reveal which case occurred.
- **Lockout.** After `AUTH_LOCKOUT_THRESHOLD` (10) consecutive failures, the
  account is locked for `AUTH_LOCKOUT_MINUTES` (15). The counter update is a
  single atomic SQL statement, so parallel guesses cannot slip past the
  threshold. While locked, the password isn't even checked. A successful
  sign-in resets the counter. The lock ends early when the owner resets their
  password, or when an administrator uses **Unlock sign-in** (`POST
  /api/admin/users/<id>/reactivate`, or `flask users reactivate EMAIL`).
  Existing sessions are not ended by a lockout.
- **Rate limit:** `AUTH_LOGIN_RATE_LIMIT` attempts per minute per client IP
  (429). This counters spraying one password across many accounts, which
  lockout alone cannot do.
- **Status checks after the password.** `403 ACCOUNT_SUSPENDED` and
  `403 EMAIL_NOT_VERIFIED` are returned only after a correct password, so they
  tell an attacker nothing.
- **Session rotation.** A successful sign-in revokes any session the browser
  already presented (reason `rotated`) and issues a brand-new one. This
  prevents session fixation.

## 6. Sessions

### Lifecycle

```mermaid
sequenceDiagram
    participant B as Browser
    participant A as Flask API
    participant D as PostgreSQL
    B->>A: POST /api/auth/login (email, password)
    A->>D: verify Argon2id hash, reset failure counter
    A->>D: INSERT user_sessions (SHA-256 of token, expiry, IP, user agent)
    A-->>B: Set-Cookie: session token (HttpOnly) + body: csrf_token
    loop every request
        B->>A: cookie (+ X-CSRF-Token on POST/PUT/PATCH/DELETE)
        A->>D: look up digest: not revoked, not expired, not idle
        A->>D: touch last_seen_at (at most once a minute)
        A-->>B: response (role and status re-read every time)
    end
    B->>A: POST /api/auth/logout
    A->>D: revoked_at = now, reason = logout
    A-->>B: cookie cleared
```

### Properties

| Property | Implementation |
|---|---|
| Token | 32 random bytes from `secrets.token_urlsafe` (256 bits) |
| Storage | Only the SHA-256 digest is stored (`user_sessions.token_hash`, unique, CHECK length 32). A database leak does not yield usable cookies |
| Cookie | `HttpOnly`, `SameSite=Lax` (configurable to `Strict`), `Path=/`, no `Domain`. With `AUTH_COOKIE_SECURE=true` (forced in production) it is `Secure` and named `__Host-phishguard_session`, so the browser refuses it on plain HTTP and from sibling subdomains |
| Absolute lifetime | `AUTH_SESSION_LIFETIME_HOURS` (12). The cookie's `Max-Age` matches |
| Idle timeout | `AUTH_SESSION_IDLE_MINUTES` (30) without a request ends the session |
| Rotation | New token at sign-in and at password change |
| Revocation | Logout, password change (all other sessions), password reset (all), suspension (all), user "sign out other sessions", user or admin revocation. Each records a `revoked_reason` |
| Fixation | The server only ever adopts tokens it generated. A planted cookie is rotated away at sign-in (covered by a test) |
| Dead cookies | Any request presenting an expired, revoked or unknown token gets `Set-Cookie` clearing it |
| Freshness | Role and status are read from `users` on every request. Demotions and suspensions apply immediately |

Expired and revoked rows stay in the table until an operator runs
`flask auth cleanup` (ACCOUNT_OPERATIONS.md). Nothing is deleted
automatically.

The browser never sees the session token from JavaScript, and the console
never writes anything secret to `localStorage` or `sessionStorage`. The only
thing it keeps there is display preferences.

## 7. CSRF protection

Three layers, all of them server-side:

1. **SameSite cookie.** Cross-site `POST`s don't carry the session cookie in
   modern browsers.
2. **Origin check.** Unsafe methods (`POST`, `PUT`, `PATCH`, `DELETE`) must
   come from the API's own origin or one listed in `CSRF_TRUSTED_ORIGINS`.
   `Origin: null` is rejected. Requests with neither `Origin` nor `Referer`
   are not browser-initiated and fall through to the token check.
3. **Synchronizer token.** `csrf_token = HMAC-SHA256(SECRET_KEY,
   "phishguard/csrf/v1:" + session token)`. It is returned by
   `/api/auth/session`, login and password change. The console keeps it in
   memory and sends it as `X-CSRF-Token`, and it is compared in constant time.
   It is bound to the session, so a rotated session has a new token.

Endpoints that read a body accept only JSON (`Content-Type: application/json`),
which an HTML form on another site cannot send. Endpoints without a body
(logout, session revocation, suspend) rely on the Origin check and the token.
Failure is `403 CSRF_FAILED`.

## 8. Password reset and email confirmation

Both use one-time tokens from the same machinery (`account_tokens`):

| Property | Reset | Confirmation |
|---|---|---|
| Lifetime | `AUTH_RESET_TOKEN_MINUTES` (30, min 5) | `AUTH_VERIFY_TOKEN_HOURS` (48) |
| Token | 32 random bytes; only the SHA-256 digest is stored | same |
| Single use | `consumed_at` is set in the same transaction that uses it. The row is locked (`FOR UPDATE`), so two concurrent uses cannot both succeed | atomic `UPDATE … RETURNING` |
| One live link | Requesting a new link retires the previous one | same |
| Delivery | Link with the token in the **URL fragment** (`/reset-password#token=…`). Browsers never send fragments to servers, so tokens stay out of access logs and `Referer` headers. The console reads the fragment, then strips it from the address bar | same; confirming takes a click, so mail scanners that pre-open links cannot spend the token |

**Forgot password** (`POST /api/auth/password/forgot`) always answers `202`
with the same message, whether or not the address exists. Mail is capped at 3
messages per address per 15 minutes, silently, and the endpoint is
rate-limited per IP (`AUTH_RECOVERY_RATE_LIMIT`).

**Reset** (`POST /api/auth/password/reset`) applies the password policy. A
policy failure leaves the link usable, so the user can try another password.
Success marks the email as confirmed (the user just proved they control the
inbox), revokes **every** session for the account, and retires other
outstanding links.

**No email provider?** Forgot and resend answer `503 EMAIL_NOT_CONFIGURED`,
and the console says so plainly. Nobody is told "check your inbox" when no
email was sent. An operator can issue a link instead with
`flask users reset-link EMAIL` (ACCOUNT_OPERATIONS.md).

Reset tokens are never logged. Mail delivery failures are logged by error type
only, because message bodies contain the links.

## 9. Email providers

`EMAIL_PROVIDER` selects one adapter in `app/auth/mail.py`:

| Provider | Use | Notes |
|---|---|---|
| `none` (default) | No email | Flows that need email say so (503) |
| `file` | Development | Each message is written as an `.eml` file to `EMAIL_FILE_DIR` (default `var/mail`, git-ignored). Refused in production |
| `smtp` | Production | Standard library `smtplib`. `SMTP_SECURITY=starttls` (usually `SMTP_PORT=587`) or `ssl` (usually 465); `none` is refused in production |

Sending happens on a small background thread pool, so a slow mail server
cannot make responses for real accounts measurably slower than for unknown
ones.

**Production integration.** Most transactional email services (Amazon SES,
Postmark, SendGrid, Mailgun, Microsoft 365) offer an SMTP relay. Point the
`smtp` adapter at it:

```ini
EMAIL_PROVIDER=smtp
EMAIL_FROM=Phishing Guard <no-reply@your-domain.example>
PUBLIC_BASE_URL=https://phishguard.your-domain.example
SMTP_HOST=smtp.provider.example
SMTP_PORT=587
SMTP_SECURITY=starttls
SMTP_USERNAME=...   # from your secret store
SMTP_PASSWORD=...   # from your secret store
```

Publish SPF, DKIM and DMARC records for the sender domain, or reset emails
will land in spam. To use an HTTP API instead of SMTP, implement the `Mailer`
protocol (one `send(sender, message)` method) and register it in
`create_dispatcher`. The rest of the code doesn't change.

## 10. The web console

- On load it calls `GET /api/auth/session`. In local mode nothing changes, and
  requests are sent with `credentials: 'omit'`. In accounts mode requests use
  `credentials: 'same-origin'`, and the CSRF token from the response is kept
  in a module variable (memory only).
- The console and API must share an origin, because session cookies are
  same-origin. In development Vite proxies `/api`. In production, serve both
  behind one reverse proxy. The sign-in page warns if `VITE_API_BASE_URL`
  points elsewhere.
- Route guards (`frontend/src/app/guards.tsx`) only decide what to render.
  Every rule they reflect is enforced by the API.
- When the API answers `AUTH_REQUIRED`, `CSRF_FAILED` or `FORBIDDEN`, the
  console asks the session endpoint again and follows the server's answer.
  An expired session lands on the sign-in page with "Your session ended", and
  after signing in you return to the page you were on. The return path is
  validated to stay inside the app.

## 11. API reference

| Endpoint | Auth | Success | Notable errors |
|---|---|---|---|
| `GET /api/auth/session` | public | 200 mode, user, `csrf_token` | — |
| `POST /api/auth/register` | public | 201 signed in · 202 check email | 400 policy · 403 `REGISTRATION_CLOSED` · 409 `EMAIL_UNAVAILABLE` (no email only) · 429 |
| `POST /api/auth/login` | public | 200 user, `csrf_token` | 401 `INVALID_CREDENTIALS` · 403 `ACCOUNT_SUSPENDED` / `EMAIL_NOT_VERIFIED` · 429 |
| `POST /api/auth/logout` | public | 200 | — |
| `POST /api/auth/password/forgot` | public | 202 (always) | 503 `EMAIL_NOT_CONFIGURED` · 429 |
| `POST /api/auth/password/reset` | public | 200 | 400 `INVALID_TOKEN` / policy · 429 |
| `POST /api/auth/email/verify` | public | 200 | 400 `INVALID_TOKEN` · 429 |
| `POST /api/auth/email/resend` | public | 202 (always) | 503 `EMAIL_NOT_CONFIGURED` · 429 |
| `GET /api/account` | signed in | 200 profile + permissions | 401 |
| `PATCH /api/account` | signed in | 200 (`display_name` only) | 400 |
| `POST /api/account/password` | signed in | 200, new `csrf_token` | 400 `INVALID_CURRENT_PASSWORD` / policy · 429 (5 per 15 min) |
| `GET /api/account/sessions` | signed in | 200 active sessions | — |
| `DELETE /api/account/sessions/<id>` | signed in | 200 | 404 (also for someone else's session) |
| `POST /api/account/sessions/revoke-others` | signed in | 200 count | — |

All errors use the standard envelope `{"error": {"message", "type", "code"},
"meta": {"request_id"}}`. Messages never include stack traces, SQL, hashes,
session identifiers or tokens.

## 12. Configuration

| Variable | Default | Purpose |
|---|---|---|
| `AUTH_ENABLED` | follows the history backend | `true` / `false` to force a mode |
| `SECRET_KEY` | none (required in production) | CSRF token derivation. Use 32+ random bytes |
| `AUTH_SESSION_LIFETIME_HOURS` | 12 | Absolute session lifetime |
| `AUTH_SESSION_IDLE_MINUTES` | 30 | Idle timeout (≤ lifetime) |
| `AUTH_COOKIE_SECURE` | false (production: true, enforced) | `Secure` cookie and `__Host-` prefix |
| `AUTH_COOKIE_SAMESITE` | `lax` | `lax` or `strict` |
| `CSRF_TRUSTED_ORIGINS` | empty | Extra origins allowed to send unsafe requests, for example when a proxy rewrites the `Host` header |
| `AUTH_LOGIN_RATE_LIMIT` | 10 | Sign-in attempts per minute per IP (0 = off) |
| `AUTH_REGISTER_RATE_LIMIT` | 5 | Registrations per minute per IP |
| `AUTH_RECOVERY_RATE_LIMIT` | 5 | Reset and verification requests per minute per IP |
| `AUTH_LOCKOUT_THRESHOLD` / `AUTH_LOCKOUT_MINUTES` | 10 / 15 | Account lockout |
| `AUTH_RESET_TOKEN_MINUTES` | 30 | Reset link lifetime |
| `AUTH_VERIFY_TOKEN_HOURS` | 48 | Confirmation link lifetime |
| `REQUIRE_EMAIL_VERIFICATION` | false | Block sign-in until confirmed (needs email) |
| `REGISTRATION_OPEN` | true | Initial value; administrators can change it at runtime |
| `PASSWORD_MIN_LENGTH` | 12 | Minimum 8 |
| `ARGON2_TIME_COST` / `ARGON2_MEMORY_COST_KIB` / `ARGON2_PARALLELISM` | 3 / 65536 / 4 | Hashing cost |
| `TRUSTED_PROXY_COUNT` | 0 | Reverse proxies in front of Flask whose `X-Forwarded-*` headers are trusted (client IP for rate limits and session records) |
| `EMAIL_PROVIDER` | `none` | `none`, `file`, `smtp` |
| `EMAIL_FROM`, `PUBLIC_BASE_URL` | — | Required with any provider; `PUBLIC_BASE_URL` must be https in production |
| `EMAIL_FILE_DIR` | `var/mail` | `file` provider only |
| `SMTP_HOST`, `SMTP_PORT`, `SMTP_SECURITY`, `SMTP_USERNAME`, `SMTP_PASSWORD`, `SMTP_TIMEOUT` | —, 587, `starttls`, —, —, 10 | `smtp` provider |
