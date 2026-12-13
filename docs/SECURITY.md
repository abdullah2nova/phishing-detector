# Security

The threat model, the controls in place, the assumptions behind them and the
risks that remain. This document describes the measures taken. It does not
claim the application is secure: no software is, and section 6 lists what is
known to be missing.

Related: [AUTHENTICATION.md](AUTHENTICATION.md) · [AUTHORIZATION.md](AUTHORIZATION.md) ·
[ROW_LEVEL_SECURITY.md](ROW_LEVEL_SECURITY.md) · [IDENTITY_TRUST.md](IDENTITY_TRUST.md) ·
[ACCOUNT_OPERATIONS.md](ACCOUNT_OPERATIONS.md) · [DATABASE.md](DATABASE.md) ·
[ENCRYPTION.md](ENCRYPTION.md).

## 1. What we protect

| Asset | Why it matters |
|---|---|
| Analyzed messages and URLs | Email bodies often contain personal data, and sometimes credentials or internal details |
| Accounts | Password hashes, email addresses, roles |
| Sessions and one-time tokens | Whoever holds one *is* the user until it expires |
| Administrative capability | Changing roles, suspending accounts, reading everyone's analyses |
| The audit trail | The record of who did what; only useful if it can't be quietly edited |

## 2. Threat model

**Trust boundaries:** browser → reverse proxy (TLS) → Flask API →
PostgreSQL, plus an outbound SMTP relay.

| Actor | Capability | Main concern |
|---|---|---|
| Anonymous internet attacker | Sends arbitrary HTTP requests, hosts malicious sites, sees nothing else | Guessing passwords, enumerating accounts, CSRF, abusing reset links |
| Registered user | Holds a valid `user` session | Reading or changing other users' data, escalating privileges |
| Analyst | Holds `stats:read_global` | Reading message content they are not entitled to |
| Network attacker | Observes or alters traffic where TLS is absent | Stealing cookies or tokens |
| Someone with a database copy | A leaked backup or a read-only SQL injection | Turning stored data into live access |
| Application defect | A future query that forgets the owner filter, or a scope handed to the wrong caller | Silently showing one user's analyses to another |
| Attacker running SQL as the runtime role | SQL injection with statement control, or a stolen `DATABASE_URL` | Since migration 0004, cannot forge an identity, create sessions, change roles, statuses or passwords, plant reset links, read password hashes or read other users' analyses without `DB_IDENTITY_KEY`. Can still read account and session metadata and the audit trail, and insert audit events. Injection inside a request acts with that request's identity ([IDENTITY_TRUST.md § 2](IDENTITY_TRUST.md#2-threats)) |
| Holder of `DB_IDENTITY_KEY` | A compromised application process or leaked key | **Out of scope.** The key is what the database trusts; rotate it on suspicion ([IDENTITY_TRUST.md § 6](IDENTITY_TRUST.md#6-key-management)) |
| Malicious administrator | Full admin role | **Partly out of scope.** Admins are trusted, but their cross-user reads and actions are audited |
| Compromised host or DB owner | Code execution on the server | **Out of scope.** Nothing in the application can defend against its own host |

**Assumptions:**

- Production runs behind a TLS-terminating reverse proxy that serves the
  console and the API from one origin, and `TRUSTED_PROXY_COUNT` matches the
  real number of proxies.
- `SECRET_KEY`, database passwords and SMTP credentials come from a secret
  store, not from the repository.
- Browsers are current: they support `SameSite` cookies, the `Origin` header
  and the `__Host-` cookie prefix.
- PostgreSQL is reachable only from the application network, with TLS
  (`sslmode=require` is the production default).

## 3. Controls by threat

| Threat | Controls | Evidence |
|---|---|---|
| **SQL injection** | All SQL through SQLAlchemy with bound parameters. Search input is LIKE-escaped and matched literally. No string-built SQL from request data. The migration validates the runtime role name against a strict pattern before using it in DDL | `test_postgres_history.py` (literal search), `test_identity_migration.py` |
| **Cross-site scripting** | React escapes all text. There is no `dangerouslySetInnerHTML`. Analyzed content, display names, user agents and audit details render as plain text. The API sends `Content-Security-Policy: default-src 'self'; object-src 'none'; frame-ancestors 'none'; …` and `nosniff`. Display names may not contain control or bidi-override characters | Frontend tests render `<img onerror>` payloads and assert no element is created |
| **CSRF** | `SameSite=Lax` cookie, Origin/Referer check, HMAC session-bound token in `X-CSRF-Token`, JSON-only bodies | `test_auth_api.py` (missing, wrong and foreign-session tokens; hostile origins; `Origin: null`) |
| **Session fixation** | The server only adopts tokens it generated. Sign-in rotates the session | Planted-token test |
| **Session hijacking** | `HttpOnly`, `Secure` and `__Host-` in production. 256-bit tokens. Only digests stored. 30-minute idle and 12-hour absolute expiry. User-visible session list with revocation | Expiry, idle and revocation tests |
| **Brute force** | Per-account lockout (10 failures / 15 min, atomic counter). Per-IP sign-in limit | Lockout test |
| **Credential stuffing** | Per-IP limit across accounts, generic errors, Argon2id cost, common-password rejection | Per-client rate-limit test |
| **Account enumeration** | Same error for unknown email, wrong password and locked account. Decoy hashing for unknown emails. Generic `202` for forgot, resend and (with email) register. Suspension and verification errors only after a correct password | Enumeration tests. Residual risk R2 below |
| **IDOR / BOLA** | Two independent layers. In the application: ownership in the SQL `WHERE` clause; the history store has no default owner, so every read needs an explicit, validated `OwnerScope`, and only `app/auth/access.py` hands out wide scopes, each after a permission check. In PostgreSQL: row-level security, forced on the three history tables, limits every query to what the transaction's identity may see; it verifies the session and the role itself ([ROW_LEVEL_SECURITY.md](ROW_LEVEL_SECURITY.md)). Not-owned answers exactly like not-found (404). Analyses cannot be modified or deleted through the API (405) or by the runtime role at all. Account endpoints take no user id | `test_data_isolation.py`, `test_ownership_contract.py`, `test_row_level_security.py` (direct SQL as the runtime role: unfiltered, forged, revoked and expired contexts, escalation attempts, pooling, concurrency) |
| **Privilege escalation / mass assignment** | Role is never accepted from clients: registration and profile payloads are field allow-listed. Role changes need `users:manage`. Self-role changes refused. Last-admin guard with row locks. Since 0004 all of this is enforced again in the database: the runtime role cannot write accounts, and the `phishguard_auth` functions require a signed capability, a verified active administrator, not-self and the last-admin rule | `test_authorization.py`, `test_identity_trust.py` (as the runtime role) |
| **Identity forgery with database access** | Transaction-bound HMAC assertions over the row-level security context; capabilities over every account change; no direct writes to identity tables; password hashes and the key store unreadable by the runtime role | `test_identity_trust.py` (forged, edited, replayed and foreign signatures; every direct write; every function without or with a misused capability), mutation checks in [IDENTITY_TRUST.md § 8](IDENTITY_TRUST.md#8-testing) |
| **Broken access control** | Mandatory per-endpoint policy, deny by default, URL-map coverage test, permissions re-read on every request | `test_auth_unit.py` policy tests |
| **Reset abuse and replay** | 256-bit single-use tokens, digest-only storage, 30-minute expiry, row lock on use, one live link per purpose, all sessions revoked after reset, tokens in URL fragments, per-address mail cap | Single-use, expiry, retired-link and email-cap tests |
| **CPU exhaustion through crafted input** | Bare-domain extraction is a single linear scan (the former regex was quadratic: ~12 s for a 10 000-character `a.a.a…`). Typosquatting skips the edit distance when lengths differ by more than 2. At most 100 URLs per message are scored and stored. Measured after the fix on a laptop: under 1 s for the worst inputs tried at the 100 000-character limit | `test_url_analyzer.py::TestAdversarialInputCost` (fails on the old code), differential test against the old regex (650 000 random inputs, no difference) |
| **Analysis abuse and AI cost** | `/api/analyze` and `/api/url-check` share one per-client-network budget (`RATE_LIMIT`, 60/min outside development; IPv6 counted per /64) and one per-account budget (`USER_RATE_LIMIT`, 30/min). The optional AI layer bills one shared account, so each call atomically reserves one unit of an all-clients minute and day budget (`AI_MAX_CALLS_PER_MINUTE` 30, `AI_MAX_CALLS_PER_DAY` 1000) and a per-account day budget (`AI_MAX_CALLS_PER_USER_PER_DAY` 100), sends at most `AI_MAX_INPUT_CHARS` (20 000) characters, and never retries (`max_retries=0`). With PostgreSQL every counter is shared by all processes and instances (migration 0005); counter keys are HMAC digests, never raw IPs or user IDs. If the counters cannot be reached, AI is skipped (fail closed) and limited endpoints answer 503 (`RATE_LIMIT_FAILURE_MODE=closed`, production default). When a budget is spent the analysis still completes, with `ai.error` saying the AI layer was skipped. Also set a spend limit at the AI provider | `test_shared_rate_limits.py` (instances sharing a limit, exact boundary under concurrency, budgets, expiry, outage and recovery, bypass attempts, role privileges), `test_security.py::TestAiCostControls` |
| **SSRF, DNS rebinding, redirects** | Not applicable by design: submitted URLs are parsed and scored offline. The server never resolves, fetches or follows them, so internal addresses and cloud metadata endpoints are never contacted. The only outbound connections are the optional AI provider (it receives message text; see the checklist in § 7) and SMTP | `test_security.py::TestAnalysisNeverTouchesTheNetwork` (any DNS lookup or socket connect during analysis fails the test) |
| **CORS misconfiguration** | Explicit allow-list (`CORS_ORIGINS`, empty by default). Credentials are never allowed cross-origin, so no other origin can make authenticated reads | `test_security.py` |
| **Information leakage** | Uniform error envelope with no stack traces, SQL, hashes, session ids or tokens. `Cache-Control: no-store` on every `/api/` response. Allow-listed log fields. DB driver errors logged without parameters | Log-redaction tests |
| **Race conditions** | Unique email constraint. Atomic lockout `UPDATE`. `FOR UPDATE` on reset tokens and admin rows. Atomic verify `UPDATE … RETURNING`. Owner check inside the revoke `UPDATE`. Two administrators demoting or suspending each other can form a lock cycle; PostgreSQL aborts one (`deadlock_detected`) and the application re-runs it (at most 3 attempts), so the loser gets 409/403 instead of a 503 | `test_concurrency.py`: multi-threaded tests on real PostgreSQL for single-use reset links, lockout counting, administrators demoting or suspending each other, concurrent role changes, session revocation and duplicate registration. Each lock was removed once as a mutation check, and the matching test failed. A deterministic deadlock test (a blocker connection forces the cycle and checks `pg_stat_database.deadlocks`) failed with `[200, 503]` without the retry |
| **Container and supply chain** | API and console images run as unprivileged users (uid 10001 / nginx 101), code owned by root, read-only root filesystems, all capabilities dropped, `no-new-privileges`. Base images pinned by digest; Python wheels installed with `--require-hashes` from lock files; `npm ci` from the lockfile. CI actions pinned to commit SHAs with a read-only token; Dependabot proposes updates as reviewed pull requests | CI: hadolint, image builds, smoke test (`id -u`, write attempt on `/app`), `pip-audit`, `npm audit`, gitleaks over the full history |
| **Insider misuse** | Admin reads of other users' history are audited, and the database grants them only in a transaction that asks explicitly, while the account is an active admin. Analysts get counts only, even in the database. Retention purges are audited (`history.purged`). The audit log is append-only for the runtime role | Audit tests, privilege tests, `test_row_level_security.py` |
| **Stolen database copy** | Argon2id password hashes. Session and reset tokens stored only as SHA-256 digests, so they can't be replayed. CSRF tokens can't be derived without `SECRET_KEY` | Schema CHECKs (`password_hash LIKE '$argon2id$%'`, digest length 32) |
| **Eavesdropping and tampering in transit** | HTTPS at the proxy, HSTS on by default in production, `Secure` `__Host-` cookie. Production refuses database `sslmode` values that allow plaintext (`disable`, `allow`, `prefer`) in `DATABASE_URL` and `MIGRATION_DATABASE_URL`, and migrations apply `DB_SSLMODE` and the same refusal, plain `alembic` included. The local-proxy exception checks every address libpq will dial (`hostaddr`, `PGHOST`, `PGHOSTADDR`), not just the host name. The negotiated database transport is logged at startup and shown by `flask db status`. SMTP requires STARTTLS or TLS. See [ENCRYPTION.md](ENCRYPTION.md) | `test_database_config.py::TestProductionTransportAndKeys`; TLS checks against a scratch server ([ENCRYPTION.md § 5.2](ENCRYPTION.md#52-application--postgresql)) |
| **Weak or reused application secrets** | Production refuses a missing, placeholder, short or low-variety `SECRET_KEY`, or one equal to `DB_IDENTITY_KEY` | `test_database_config.py::TestProductionTransportAndKeys` |

### Least privilege in the database

The runtime role (`phishguard_app`) is not a superuser, has no `BYPASSRLS`,
does not own any table, and cannot create objects. Migrations `0002`, `0003`
and `0004` grant only what the code needs:

| Table | Runtime role |
|---|---|
| `analyses`, `url_findings`, `detection_indicators` | `SELECT`, `INSERT`, filtered by row-level security. No `UPDATE`, `DELETE` or `TRUNCATE` (since 0003; the retention purge runs as the schema owner) |
| `alembic_version` | `SELECT` only |
| `users` | `SELECT` on every column except `password_hash` (since 0004). No `INSERT`, `UPDATE` or `DELETE`: changes go through `phishguard_auth` |
| `user_sessions` | `SELECT` only (since 0004) |
| `account_tokens` | `SELECT` only (since 0004) |
| `audit_events` | `SELECT`, `INSERT`. `UPDATE`, `DELETE` and `TRUNCATE` revoked |
| `system_settings` | `SELECT` only (since 0004) |
| `phishguard_auth` functions | `EXECUTE` on the 20 account functions, each of which demands a signed capability |
| `phishguard_keys` (key store) | Nothing: no `USAGE` on the schema |

Tables added by later migrations start `SELECT`-only for the runtime role
(0003 narrows the bootstrap's default privileges). These are verified against
a live server in `test_identity_migration.py` and `test_row_level_security.py`,
and the application reports the posture: `flask db status`, and
`/health/ready` when `DB_REQUIRE_ROW_SECURITY` is on (the production default).

### What row-level security does and does not protect against

| Threat | Protected? |
|---|---|
| A query that forgets the ownership filter | Yes |
| Application access mistakes: a wrong scope, a stale principal, a demoted admin, a revoked session mid-request | Yes, for history |
| Arbitrary SQL as the runtime role (injection, stolen credentials) | Since 0004, yes for forged contexts: the context must be signed for the transaction with `DB_IDENTITY_KEY`. Injection inside a request still reads what that request's user may read. History and the audit trail cannot be changed, deleted or truncated |
| A compromised schema owner or superuser | No |
| A stolen backup | No (RLS filters queries; it does not encrypt) |

Details and the reasoning: [ROW_LEVEL_SECURITY.md § 8](ROW_LEVEL_SECURITY.md#8-trust-boundary-what-this-does-and-does-not-protect-against).

## 4. Security headers

Every API response carries `Content-Security-Policy`,
`X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`,
`Referrer-Policy: strict-origin-when-cross-origin`, `Permissions-Policy`,
`Cache-Control: no-store` (under `/api/`), an `X-Request-ID`, and HSTS when
`HSTS_ENABLED=true` (the default in production).

The console's HTML is served by your static host or reverse proxy, not by
Flask, so **configure headers there too** (see section 7).

## 5. Logging

- Structured JSON logs with an allow-list of fields: request id, endpoint,
  status, timing, user id, error type, and a few more. Free-form request data
  never reaches the log formatter.
- Never logged: passwords, session tokens, CSRF tokens, reset or confirmation
  links, message text, URLs under analysis, SQL parameters.
- Correlation IDs: a client's `X-Request-ID` is kept only if it matches
  `^[A-Za-z0-9_-]{8,64}$`, otherwise a random one is used, so it cannot
  inject line breaks or fake fields into a log line (`test_observability.py`).
- Metrics (`/metrics`) need a bearer token (`METRICS_TOKEN`, compared in
  constant time), answer 404 when no token is configured, are never proxied
  by nginx, and carry no user, IP or message labels. Labels are Flask
  endpoint names and fixed enumerations ([OBSERVABILITY.md](OBSERVABILITY.md)).
- CSRF rejections, authorization denials and undeclared endpoints are logged
  at warning or error level. Sign-in failures, lockouts and every account
  change go to `audit_events`. A failed sign-in for an address with no
  account is logged at info level without the address.

## 6. Residual risks and limitations

| # | Risk | Why it remains | Mitigation |
|---|---|---|---|
| R1 | **Rate limits are fixed-window and need the database** | Counters are shared through PostgreSQL (migrations 0005, 0006) with fixed windows: a client can send up to twice a limit across a window boundary (pinned by a test: exactly 2 ×). With `RATE_LIMIT_BACKEND=memory` (no database) limits are per process again. A stolen runtime database password can add hits (exhaust budgets) but not lift or reset limits. **Decision 2026-12-12: retain.** Sliding-window and token-bucket designs were evaluated against measurements and would not materially improve protection ([SCALABILITY.md § 3](SCALABILITY.md#algorithm-review-2026-12-12)). A concurrency defect that let callers exceed limits near boundaries was found and fixed in 0006 (§ 10) | Keep the nginx per-IP limits in front; rate-limit at the edge or WAF too. Set a spend limit at the AI provider |
| R2 | **Registration reveals taken addresses when email is off** | Without email there is no private channel, so a duplicate gets 409 | Configure email (registration then answers 202 for everyone). Per-IP rate limit |
| R3 | **Targeted lockout** | Anyone who knows an address can lock it for 15 minutes by failing sign-ins from many IPs | Short lockout window. A password reset or an administrator's unlock clears the lock. Alert on `auth.account_locked` bursts |
| R4 | **No multi-factor authentication** | Out of scope for this milestone | TOTP or WebAuthn is the recommended next step |
| R5 | **No breached-password check** | Only a built-in list of common passwords is checked | Add a k-anonymity breached-password lookup |
| R6 | **Stolen cookie works until it expires** | Sessions are not bound to IP or user agent, which would break mobile users | `HttpOnly` and `Secure` cookies, short idle timeout, user and admin revocation |
| R7 | **Admins can read every analysis** | By design, for incident response | Every cross-user read is audited. Keep the admin group small |
| R8 | **The audit log trusts the database owner** | Privileges stop the application, not a DBA | Ship logs and audit events to an external SIEM; restrict the owner role |
| R9 | **Argon2 cost is a DoS lever** | Each sign-in uses ~64 MiB for a moment | Size worker memory for concurrent sign-ins; proxy rate limits |
| R10 | **Client IP depends on proxy configuration** | A wrong `TRUSTED_PROXY_COUNT` lets clients spoof `X-Forwarded-For` | Set it to exactly the number of proxies you run |
| R11 | **"Account exists" emails can be triggered by others** | Someone registering your address sends you a notice | Capped at 3 emails per address per 15 minutes |
| R12 | **No self-service account deletion or data export** | Erasure is an operator task | Documented procedure in ACCOUNT_OPERATIONS.md |
| R13 | **Resolved: Python dependency audit automated** | CI runs `pip-audit` over the runtime, development and load-test locks and `npm audit` on every push; Dependabot proposes updates | Section 8 |
| R14 | **Concurrency is tested, not proven** | `test_concurrency.py` forces real overlap on the critical sections and checks invariants, but a passing run covers the interleavings it produced, not every possible one. Two same-user races are accepted: two simultaneous password changes from one account end with the later password, and two simultaneous "sign out other sessions" calls can sign each other out | Keep the row locks and atomic statements; extend the suite when a new sensitive operation is added |
| R15 | **Resolved: history store default owner** | Previously the store's `owner` argument defaulted to `EVERYONE`, so a route that forgot it would have shown other users' data. Now there is no default on any read or write, malformed scopes are refused, and only the access layer can hand out wide scopes. Since migration 0003 the database enforces ownership as well (row-level security), so raw SQL mistakes in the application are caught too | `tests/test_ownership_contract.py`, `tests/test_row_level_security.py` |
| R16 | **Resolved: operator purge** | `flask history purge` deletes by age across all owners, so it must stay an operator task | Since 0003 it runs as the schema owner only: the runtime role has no `DELETE` on history at all, the maintenance policies apply to the owner only, and every confirmed purge writes a `history.purged` audit event. Still CLI-only and dry-run by default |
| R17 | **Resolved: development-only pytest advisory** | CVE-2025-71176 affected pytest's `/tmp/pytest-of-{user}` directories on UNIX (pytest through 9.0.2) | pytest upgraded to 9.0.3 (with Pygments 2.21.0, its new dependency). Before upgrading, the suite ran on 8.0.0 with pytest 9 deprecations as errors: no deprecated API was in use. `pytest-cov 4.1.0` still works. Section 8 |
| R18 | **Narrowed: row-level security trusted SQL run as the runtime role** | Migration 0004 signs the context per transaction and moves every identity change behind capability-checked functions, so the runtime role's credentials alone no longer let anyone impersonate a user. What remains: the key holder is fully trusted (R20), injection inside a request keeps that request's identity, and identity metadata stays readable (R21) | [IDENTITY_TRUST.md](IDENTITY_TRUST.md); `tests/test_identity_trust.py` |
| R19 | **Database-level gaps in RLS** | The idle timeout is checked by the application only; constraint errors can reveal that an ID exists (only through arbitrary SQL); the identity tables rely on privileges, not RLS. (Claiming the workspace mode now needs a signature, since 0004) | See [ROW_LEVEL_SECURITY.md § 14](ROW_LEVEL_SECURITY.md#14-known-limitations) |
| R20 | **`DB_IDENTITY_KEY` is the trust anchor** | Whoever holds it can sign any identity and any account change; the owner role can read its HMAC pads | Keep it in a secret store, only in the web workers' environment; rotate on suspicion (`flask db identity-key install`/`retire`); restrict the owner role |
| R21 | **Identity metadata readable, audit events forgeable by the runtime role** | Sign-in reads accounts before anyone is known; the application appends audit events | Token digests cannot be turned into cookies or links. Ship `audit_events` to an external store if forged entries matter. A narrower definer role for the functions is a further step ([IDENTITY_TRUST.md § 9](IDENTITY_TRUST.md#9-residual-risks)) |
| R22 | **Encryption at rest and of backups depends on the operator** | Community PostgreSQL has no built-in data-file encryption, and the application cannot see the storage. Analyzed content is not encrypted at the field level: it would break history search ([ENCRYPTION.md § 8](ENCRYPTION.md#8-application-level-field-encryption--assessed-not-implemented)) | Storage or volume encryption and public-key backup encryption, as in [ENCRYPTION.md](ENCRYPTION.md) §§ 6–7. Row-level security limits what live database credentials can read |

| R23 | **A database that freezes without closing connections holds requests** | TCP timeouts end connections to a host that stops acknowledging (about 10 s). A server process that is frozen while its kernel still acknowledges packets (for example a paused container) gives no such signal, and its own `statement_timeout` cannot run: requests wait until it resumes. **Measured** (`db-pause`, 30 s freeze): requests waited up to 29.7 s, 10 of 367 failed with 503, `/health/live` stayed fast, and service was normal again 0.0 s after the freeze ended. **Decision: retain.** A client-side deadline would need a cancel request, which a frozen server cannot serve either; killing sockets from another thread is fragile | Database health monitoring and failover on the platform; nginx `proxy_read_timeout` (35 s) bounds what clients see; give orchestrator readiness probes a timeout (readiness hangs too). [PERFORMANCE.md § 6.3](PERFORMANCE.md) |
| R24 | **Analysis availability depends on the database** | With `RATE_LIMIT_FAILURE_MODE=closed`, analyses answer 503 while the counters cannot be reached, by design: the alternative is unlimited use. **Measured** (`db-stop`): 503 within 0.4 s while PostgreSQL was down, and requests succeeded 0.2 s after it was back, without restarting the API. **Decision: retain** | `local` mode trades this for per-process limits; managed PostgreSQL with failover |
| R25 | **`METRICS_TOKEN` is a static bearer secret** | Whoever holds it can read operational counts (no user data, no personal labels: tested). Rotating it means changing the scraper and the API together, with a short gap of 401 scrapes. **Decision: retain.** Accepting a second token during rotation was considered; the exposure (aggregate counts) does not justify the extra code | Keep it in the secret store, send it only on the private network (nginx never proxies `/metrics`), rotate it like other secrets and on staff changes |
| R26 | **The load-test overlay weakens settings on purpose** | `loadtest/docker-compose.loadtest.yml` opens registration and points the AI client at a fake provider. **Decision: retain,** because realistic load needs it. It only ever runs on a CI runner's own containers or a developer's machine, needs `LOADTEST_RESULTS` set, and is never part of `docker-compose.prod.yml` or an image | Used only by `loadtest/run.sh` against the local stack; never combine it with a production deployment. The release checklist checks this ([RELEASE_CHECKLIST.md](RELEASE_CHECKLIST.md)) |
| R27 | **Anyone can spend the shared AI budget** | The service-wide budgets (`AI_MAX_CALLS_PER_MINUTE` 30, `AI_MAX_CALLS_PER_DAY` 1000) are shared by design to cap cost. Many accounts or addresses together can use them up; analyses then run without the AI layer for everyone until the window resets. This degrades results, never availability or cost. **Decision: retain** | The per-account day budget (100) and per-IP and per-account request limits slow it down. Close self-registration for internal deployments. Alert on `phishguard_ai_skipped_total{reason="day"}`. Keep the provider's spend limit |

The analysis engine itself is a heuristic screening tool. Its limitations are
listed in the README.

## 7. Production hardening checklist

- [ ] `APP_ENV=production`. Startup then enforces secure cookies, the Argon2
      floor, https links and no file mailer, and refuses anonymous history.
- [ ] `SECRET_KEY`: at least 32 random bytes from a secret store
      (`python -c "import secrets; print(secrets.token_urlsafe(48))"`), and
      different from `DB_IDENTITY_KEY`. Startup refuses placeholders, short
      keys and a reused identity key.
- [ ] TLS at the proxy, HSTS left on (the production default), and
      `TRUSTED_PROXY_COUNT` set correctly.
- [ ] Database TLS: `DB_SSLMODE=verify-full` with the server's CA
      (`PGSSLROOTCERT` or `sslrootcert=`). `flask db status` shows
      `transport: verified`. Production refuses `disable`, `allow` and `prefer`.
- [ ] Storage encryption under PostgreSQL's data directory, WAL and replicas
      ([ENCRYPTION.md § 6](ENCRYPTION.md#6-encryption-at-rest-database-files--operator-responsibility)).
- [ ] Console and API on **one origin**. The console image
      (`frontend/Dockerfile`) does this and sends
      `Content-Security-Policy: default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; font-src 'self'; connect-src 'self'; object-src 'none'; base-uri 'self'; frame-ancestors 'none'; form-action 'self'`,
      `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`,
      `Referrer-Policy: no-referrer` and HSTS
      (`frontend/nginx/snippets/console-headers.conf`; checked by the CI smoke
      test). Another web server must send the same headers.
- [ ] Behind a load balancer or CDN, configure the real client address in
      nginx (`set_real_ip_from`, see `frontend/nginx/default.conf`) and
      `TRUSTED_PROXY_COUNT` to the true number of hops, and make the API
      unreachable except through the proxy.
- [ ] Proxy-level rate limits on `/api/auth/`, `/api/analyze` and
      `/api/url-check` (R1). The production compose's nginx has a baseline.
- [ ] AI layer: leave `ANTHROPIC_API_KEY` unset unless sending message text
      to the provider is acceptable for your users (say so in your privacy
      notice). If set, keep the `AI_MAX_*` budgets and set a monthly spend
      limit in the provider's console.
- [ ] Email via an authenticated SMTP relay with SPF, DKIM and DMARC, or
      leave it off and use `flask users reset-link`.
- [ ] `AUTH_COOKIE_SAMESITE=strict` if nobody follows links into the console
      from other sites.
- [ ] Close self-registration (Settings → Access control) for internal-only
      deployments.
- [ ] Benchmark and raise `ARGON2_MEMORY_COST_KIB` / `ARGON2_TIME_COST` to
      about 0.5 s per hash on your hardware.
- [ ] Forward application logs and `audit_events` to monitoring. Alert on
      `auth.account_locked`, `csrf_token_rejected` and `access_policy_missing`.
- [ ] Schedule `flask auth cleanup --yes` (weekly) and backups encrypted to
      a public key whose private half is kept away from the backups
      ([ENCRYPTION.md § 7](ENCRYPTION.md#7-backup-encryption--operator-responsibility-procedure-verified)).
- [ ] Keep `phishguard_app` as the runtime role, and run migrations and
      `flask history purge` only with the owner role (`MIGRATION_DATABASE_URL`),
      never from the web workers' environment.
- [ ] `/health/ready` reports `"row_security": "enforced"` (keep
      `DB_REQUIRE_ROW_SECURITY` on). Never give the runtime role `BYPASSRLS`
      or table ownership.
- [ ] `DB_IDENTITY_KEY` (32+ random bytes) and `DB_IDENTITY_KEY_ID` come from
      the secret store, the key is installed (`flask db identity-key status`),
      and `/health/ready` reports `"identity_trust": "enforced"`. Never grant
      the runtime role write access to the identity tables or `USAGE` on
      `phishguard_keys`.

## 8. Dependency audit (2026-12-11)

Run by hand with `pip-audit 2.10.1` (installed in a separate virtualenv, not
in the project) over the exact installed versions, plus `npm audit` for the
console.

| Package | Advisory | Exposure here | Action |
|---|---|---|---|
| Flask 3.1.2 | CVE-2026-27205: missing `Vary: Cookie` when Flask's `session` is only tested for keys | None found: the app never uses Flask's `session` (sessions are its own server-side cookie) and every `/api/` response is `no-store` | Upgraded to the 3.1.3 patch release anyway; full test suites pass |
| pytest 8.0.0 | CVE-2025-71176 (also PYSEC-2026-1845, GHSA-6w46-j5rx-g56g): predictable `/tmp` directory on UNIX, fixed in 9.0.3 | Development and CI only | **Upgraded to 9.0.3** (R17). No other package changed except Pygments 2.21.0, pulled in by pytest 9 |
| npm packages | — | `npm audit`: 0 vulnerabilities | — |

Re-run after the row-level security work (migration `0003`), which added no
dependency: `pip-audit` over all 40 installed packages found only the pytest
advisory above, and `npm audit` (all packages, and production only) found 0
vulnerabilities.

Re-run after the pytest upgrade: `pip-audit 2.10.1` over all 41 installed
packages found **no known vulnerabilities**, and `npm audit` found 0.

An audit is a snapshot: re-run it before each release. Since 2026-12-12 CI
runs `pip-audit` over both lock files and `npm audit` on every push, and
Dependabot proposes dependency and base-image updates weekly.

## 9. Review of the scaling and operations work (2026-12-12)

This was an internal review of the shared limits, metrics, backups, load
tests and failure handling, done by reading the code and running the tests
listed. **It is not an external penetration test, and none has been done.**

| Area | Finding | Status | Evidence |
|---|---|---|---|
| Rate-limit bypass | Switching between `/api/analyze` and `/api/url-check`, between instances or between IPv6 addresses inside one /64 shares one allowance. `X-Forwarded-For` counts only behind a configured proxy. Accounts are limited across addresses. Fixed windows allow up to 2× a limit across a boundary (R1) | Verified; R1 accepted | `test_shared_rate_limits.py`; CI saturation run (60 allowed, 19 301 refused) |
| AI cost | Budgets are reserved atomically before each call and fail closed. The SDK never retries (`max_retries=0`), and timeouts end a call | Verified | `test_shared_rate_limits.py`, `test_resilience.py` (real SDK against a fake provider; mutation checks); load runs prove every AI call reached the fake provider and stayed within the minute budget |
| Counter privacy | Buckets are HMAC digests keyed from `SECRET_KEY`; no IP, user ID or email address in the table, the logs or metric labels | Verified | `test_no_raw_identifier_reaches_the_database`, `test_labels_never_carry_client_supplied_or_personal_values` |
| Counter integrity | The runtime role can only call `take()` and `purge_expired()`. It cannot read, lower or reset counters. A stolen runtime password can add hits (exhaust budgets) but not remove them | Verified; residual part accepted (R1) | `test_counters_can_be_counted_but_not_read_lowered_or_reset` |
| Auth boundaries | `/metrics` has its own token and is absent without one. The endpoint-policy coverage test includes it | Verified | `test_observability.py`, `test_auth_unit.py`, CI smoke (401 without token, not proxied) |
| Session and CSRF | Unchanged. The load harness itself was refused with 403 when it signed in with a session cookie but no CSRF token, as a browser that kept a stale cookie would be | Verified | `test_auth_api.py`; local load run (`csrf_token_rejected`) |
| Concurrent admin actions | Unchanged; deadlock retry stays bounded (3 attempts) | Verified earlier | `test_concurrency.py` |
| Connection exhaustion | Pool exhaustion answers 503 within `DB_POOL_TIMEOUT` and returns every connection. **Found and fixed:** a database host that vanished without closing connections could hold request threads for the kernel's retransmission limit (minutes); keepalives and `tcp_user_timeout` now end them in about 10 s. A frozen server remains (R23) | Fixed; R23 accepted | `test_resilience.py`, `test_database_config.py`; CI `fault db-partition` run (27 × 503, slowest 22 s, ready again afterwards) |
| Metrics storage | **Found and fixed:** every recycled Gunicorn worker left about 30 KiB of metric files in the 16 MiB `/tmp`, which would fill within days of steady traffic (SIGBUS on a full tmpfs). Dead workers' files are now folded into two archive files under a lock | Fixed | `TestDeadWorkerArchive` (exact exposition preserved; mutation checks) |
| Log injection | Correlation IDs are validated against a strict pattern. Log fields are allow-listed | Verified | `test_correlation_ids_cannot_inject_log_content`, `test_secrets_and_content_never_reach_the_logs` |
| Redis | Not used, so there is no new service, credential or exposure | N/A | [SCALABILITY.md](SCALABILITY.md) § 2 |
| Retention | Expired counters are purged in bounded batches. Analysis history retention is unchanged (no automatic deletion, by decision). Backups are pruned only with `--apply` and keep a minimum count | Verified | `test_expired_counters_are_purged_and_live_ones_kept`; DR rehearsal |
| Backup confidentiality | Dumps are encrypted to a public key and checked for absent plaintext (`PGDMP`). The identity key store and counters are excluded. Passwords come only from a pgpass file (`PGPASSWORD` refused) | Verified locally and in CI; production backups not set up | [DISASTER_RECOVERY.md](DISASTER_RECOVERY.md) |
| Containers | The load-test and fake-provider containers run unprivileged, read-only, with no capabilities, on an internal network with no route out | Verified by configuration; CI runs them | `loadtest/docker-compose.loadtest.yml`, hadolint |
| Dependencies | Locust and its dependencies are hash-locked in `loadtest/requirements.lock`, never installed in the application image, and audited in CI | Verified | CI `pip-audit` |

## 10. Pre-release review for `1.0.0-rc.1` (2026-12-12)

An internal review before the first release candidate
([RELEASE_CHECKLIST.md](RELEASE_CHECKLIST.md)): code and configuration read
again, the full test suites run, load and fault benchmarks run on CI runners,
and PgBouncer tested in an isolated CI job. **It is not an external
penetration test, and none has been done.** Earlier reviews (§§ 8–9) still
apply.

| Area | Finding | Decision | Evidence |
|---|---|---|---|
| Rate-limit bypass | **Found and fixed (moderate):** `take()` read the clock before waiting for its row locks. Concurrent requests near a window boundary could reset a counter and get through well past the limit: 79–101 allowed where at most 40 were due (16 threads, limit 10, 1 s windows). It affected every limit, including sign-in and the AI budgets. Exploiting it needs many concurrent requests timed at boundaries; the nginx per-IP limits in front reduce it, but do not remove it | Fixed in migration 0006 (clock read after locking; windows never move backwards). Mutation-checked | `TestWindowBoundariesAndContention` (fails 79 > 40 on the 0005 body), `TestMigration` |
| Rate-limit algorithm | Fixed windows allow 2 × a limit across a boundary (pinned by a test). Sliding-window counter, token bucket and sliding log evaluated | Retain (R1); none materially improves protection | [SCALABILITY.md § 3](SCALABILITY.md#algorithm-review-2026-12-12) |
| AI budget exhaustion | Budgets never exceeded in any of 20 benchmark runs (in the first set, normal, db-latency and sustained used exactly their windows' budget). The shared budget can be spent by many clients together, degrading analyses to rule-based for everyone. Every analysis locks the two global budget rows, which serialise under heavy concurrency (measured locally) | Retain (R27); contention remedy documented, not needed at measured load | [PERFORMANCE.md §§ 6.3–6.5](PERFORMANCE.md) |
| Authentication and authorization | No change since the last reviews. Every endpoint declares a policy (coverage test) | Verified | full suites: 539 passed with PostgreSQL, 269 without |
| Admin concurrency, last administrator | Two administrators demoting or suspending each other leave one standing; the last active administrator cannot be removed (enforced in database functions too); deadlocks retried, bounded | Verified | `test_concurrency.py`, `test_identity_trust.py::…the_last_administrator_stays` |
| PostgreSQL privileges and RLS | 0006 changes only a function body: owner, `SECURITY DEFINER`, `search_path`, `lock_timeout` and grants checked identical before and after, and after a downgrade | Verified | `TestMigration.test_0006_…` |
| Identity assertion trust | Signatures bind the backend PID and transaction start. Through PgBouncer both stayed constant within every transaction | Verified (no pooler is supported, see below) | `tests/pooler_compat.py` |
| Connection pooler | PgBouncer 1.26.1 tested in isolation. Transaction pooling kept row-level security, identity trust and the shared limits intact (541-test suite through it), but: the statement timeout cannot be delivered as configured (connection refused, or no timeout at all if the option is dropped); one client's session-level settings reach other clients; the transport check reports the pooler's leg, not the application's; prepared statements need tracking | **Do not enable.** Documented what a supported setup would need | [SCALABILITY.md § 4.1](SCALABILITY.md#41-connection-poolers-pgbouncer) |
| Encryption keys and recovery | `DB_IDENTITY_KEY` install, retire and loss procedures; backups encrypted to a public key whose private half is escrowed elsewhere. Losing `METRICS_TOKEN` added to the lost-secrets table | Verified procedures; production key custody is the operator's | [DISASTER_RECOVERY.md § 3](DISASTER_RECOVERY.md#3-procedures), CI rehearsal |
| Session and CSRF | Unchanged; covered by the auth suites | Verified | `test_auth_api.py`, `test_auth_unit.py` |
| Metrics endpoint | Off without a token, bearer token compared in constant time, never proxied by nginx, no personal labels. New `phishguard_build_info{version}`: the label comes only from the `VERSION` file and anything but a plain version reads `unknown`, so it cannot carry injected text | Verified; R25 retained | `test_observability.py`, `test_release.py`, CI smoke |
| Log privacy and retention | Allow-listed fields, validated correlation IDs; retention is the log platform's, to match the privacy policy | Verified; retention open (release checklist § 7) | `test_observability.py` |
| Backup confidentiality, restore integrity | Encrypted (no `PGDMP` plaintext), checksummed, every table compared after restore, corrupted and keyless restores refused | Verified locally and in CI; production backups not set up | [DISASTER_RECOVERY.md § 4](DISASTER_RECOVERY.md#4-rehearsal-results) |
| Database failure behaviour | Stopped database: 503 within 0.4 s, service back 0.2 s after restart. Partition: failures within 22.5 s, back immediately. Frozen database: requests held up to 29.7 s | R23, R24 retained with measurements | [PERFORMANCE.md § 6.3](PERFORMANCE.md) |
| Containers | Non-root (UID 10001), read-only root filesystems, all capabilities dropped, `no-new-privileges`, digest-pinned base images, allow-list build contexts; the image now also contains `VERSION` | Verified | CI smoke test, hadolint |
| Dependencies and supply chain | Hash-locked Python, `npm ci`, actions pinned by SHA, `pip-audit`, `npm audit`, gitleaks and Dependabot. The PgBouncer workflow installs PgBouncer from the PostgreSQL project's signed apt repository, unpinned, on a CI runner only; it is never part of an image | Verified; the unpinned test tool is accepted (test-only) | CI |
| Load-test overlay | Still weakens settings on purpose; requires `LOADTEST_RESULTS`, never in the production compose or an image | R26 retained | `loadtest/docker-compose.loadtest.yml` |
