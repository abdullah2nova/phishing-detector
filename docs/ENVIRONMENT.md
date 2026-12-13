# Environment Reference

Every setting Phishing Guard reads, where it is read, and what production
requires. The source of truth is [config.py](../config.py) (API),
[gunicorn.conf.py](../gunicorn.conf.py) (server),
[docker-compose.prod.yml](../docker-compose.prod.yml) (production-like stack)
and [frontend/.env.example](../frontend/.env.example) (console build).

- **Secret** means the value must come from a secret store (or the git-ignored
  `.env` / `.env.production` locally), never from the repository, an image,
  a `VITE_*` variable or a log.
- Production (`APP_ENV=production`) **refuses to start** on an unsafe
  combination. The checks are listed in [§ 9](#9-what-production-refuses).
- Booleans accept `true/1/yes/on`. Security flags marked *flag* also reject
  typos instead of quietly treating them as false.
- The Docker image sets `FLASK_SKIP_DOTENV=1`: a `.env` file is a local
  development convenience only, read by `flask` and `run.py`.

## 1. Runtime profile and core secrets

| Variable | Default | Production | Notes |
|---|---|---|---|
| `APP_ENV` | `development` | `production` | `development`, `testing` or `production`. The image sets `production` |
| `SECRET_KEY` | none | **required, secret** | Signs CSRF tokens. At least 32 random characters, not a placeholder, different from `DB_IDENTITY_KEY`. `python -c "import secrets; print(secrets.token_urlsafe(48))"` |
| `LOG_LEVEL` | `INFO` | `INFO` | API log level. Logs are JSON lines on stderr; fields are allow-listed |
| `FLASK_DEBUG` | `false` | never set | Development profile only |
| `HOST` | `127.0.0.1` | — | `run.py` only (development server). `run.py` refuses to start in production |

## 2. Server (Gunicorn, in the API image)

| Variable | Default | Notes |
|---|---|---|
| `PORT` | `8000` | Listen port inside the container |
| `WEB_CONCURRENCY` | `2` | Worker processes. Each holds its own rate-limit counters and database pool |
| `GUNICORN_THREADS` | `4` | Threads per worker (`gthread`) |
| `GUNICORN_LOG_LEVEL` | `info` | Gunicorn's own log (access log is off; the API logs each request itself) |

Fixed in `gunicorn.conf.py`, not configurable by environment: 30 s worker
timeout, 25 s graceful shutdown, request line ≤ 4094 bytes, ≤ 100 headers of
≤ 8190 bytes, headers with underscores dropped, no forwarded-header trust at
the Gunicorn layer (the API's `TRUSTED_PROXY_COUNT` decides), control socket
off, worker recycling after ~1000 requests.

**Memory sizing.** Argon2id uses `ARGON2_MEMORY_COST_KIB` (64 MiB by default)
per concurrent sign-in or registration. Worst case per container:
`WEB_CONCURRENCY × GUNICORN_THREADS × 64 MiB` plus about 100 MiB per worker.
The defaults (2 × 4) need up to about 0.7 GiB; the compose file allows 1 GiB.

## 3. Request limits

| Variable | Default | Notes |
|---|---|---|
| `MAX_REQUEST_SIZE` | `1048576` | Bytes; larger bodies get 413. The bundled nginx enforces the same 1 MiB |
| `MAX_MESSAGE_LENGTH` | `100000` | Characters per analyzed message |
| `MAX_URL_LENGTH` | `8192` | Characters per checked URL |
| `REQUEST_TIMEOUT` | `10` | Seconds allowed for the optional AI provider call |
| `RATE_LIMIT` | `60` (prod), `0` (dev) | Analysis requests (`/api/analyze` and `/api/url-check` together) per client network per minute: the IPv4 address, or the /64 of an IPv6 address. 0 disables |
| `USER_RATE_LIMIT` | `30` (prod), `0` (dev) | Analysis requests per signed-in account per minute, both endpoints together. 0 disables |
| `RATE_LIMIT_BACKEND` | `database` with PostgreSQL, else `memory` | `database`: counters in PostgreSQL (migration 0005), shared by every worker and instance. `memory`: per process, so limits multiply by `WEB_CONCURRENCY` × instances (logged as a warning in production) |
| `RATE_LIMIT_FAILURE_MODE` | `closed` (prod), `local` (dev) | When the counters cannot be reached: `closed` answers 503 on limited endpoints; `local` falls back to per-process counters. Both log `rate_limit_backend_unavailable` at ERROR on every occurrence. The AI budget always fails closed |
| `TRUSTED_PROXY_COUNT` | `0` | Number of reverse proxies whose `X-Forwarded-*` headers are trusted. Must equal the real number of hops: too high lets clients spoof their IP, too low makes every client look like the proxy. `1` in the compose stack (nginx) |
| `CORS_ORIGINS` | empty | Extra browser origins allowed to call the API cross-origin. Bare origins only (`https://host[:port]`); `https` only in production; no `*`. Sign-in never works cross-origin |
| `HSTS_ENABLED` | on in production (*flag*) | Sends `Strict-Transport-Security` on API responses |
| `API_PREFIX` | `/api` | Leave unchanged: the console and nginx assume `/api` |

## 4. Database

| Variable | Default | Production | Notes |
|---|---|---|---|
| `DATABASE_URL` | none | **required for accounts/history, secret** | Runtime role (`phishguard_app`). `postgresql://USER:PASSWORD@HOST:5432/DB`. Never logged |
| `MIGRATION_DATABASE_URL` | none | operator only, **secret** | Schema owner (`phishguard_owner`) for `flask db …` and operator commands. Give it only to the one-off migration/operator process, never to the serving API |
| `HISTORY_BACKEND` | `database` if `DATABASE_URL` is set, else `memory` | — | Production refuses to keep history in memory unless set to `memory` explicitly |
| `DB_SSLMODE` | `require` (prod), libpq default (dev) | `verify-full` recommended | An `sslmode` written in the URL wins. Production refuses `disable`, `allow`, `prefer` |
| `DB_TLS_TERMINATED_LOCALLY` | `false` (*flag*) | only for a loopback TLS proxy | Allows plaintext to a proxy on 127.0.0.1 / a Unix socket that encrypts onward (e.g. a cloud SQL auth proxy) |
| `DB_REQUIRE_ROW_SECURITY` | on in production (*flag*) | keep on | Readiness fails unless row-level security really applies to the runtime role |
| `DB_IDENTITY_KEY` | none | **required with PostgreSQL, secret** | Identity-trust HMAC key: URL-safe base64 of 32–64 random bytes. `python -c "import secrets; print(secrets.token_urlsafe(32))"`. Must be installed in the database (`flask db identity-key install`) |
| `DB_IDENTITY_KEY_ID` | `k1` | set explicitly | Key IDs are never reused; a rotated key gets a new ID |
| `DB_POOL_SIZE` / `DB_MAX_OVERFLOW` | `5` / `5` | — | Per worker process. Total connections ≈ `WEB_CONCURRENCY × (size + overflow)` |
| `DB_POOL_TIMEOUT` | `10` | — | Seconds to wait for a pooled connection, then 503 |
| `DB_POOL_RECYCLE` | `1800` | — | Seconds before a connection is replaced |
| `DB_CONNECT_TIMEOUT` | `5` | — | Seconds |
| `DB_STATEMENT_TIMEOUT_MS` | `5000` | — | Per statement; 0 disables |
| `DB_TCP_USER_TIMEOUT_MS` | `10000` | — | Drops a connection whose peer stopped answering (Linux); also enables TCP keepalives; 0 disables both |
| `DB_SLOW_QUERY_MS` | `0` | — | Log statements slower than this (SQL text only, never parameters) |
| `DB_STARTUP_CHECK` | `true` | — | Probe once at startup and log the outcome; the app starts even if the database is down |
| `DB_RUNTIME_ROLE` | `phishguard_app` | — | Read by migrations when granting privileges |
| `HISTORY_RETENTION_DAYS` | `0` | choose one | Used by `flask history purge` (run it on a schedule); nothing is deleted automatically. 0 keeps everything |
| `STORE_ANALYSIS_HISTORY` | `false` (prod), `true` (dev) | — | Save analyses |
| `ENABLE_HISTORY_ENDPOINTS` | `false` (prod), `true` (dev) | — | Serve `/api/history` and `/api/stats`; requires accounts in production |
| `MAX_HISTORY_ITEMS` | `1000` | — | In-memory backend cap |

## 5. Accounts and sign-in

| Variable | Default | Notes |
|---|---|---|
| `AUTH_ENABLED` | on when history uses PostgreSQL | Accounts need the database |
| `AUTH_COOKIE_SECURE` | `true` in production | Production refuses `false` with accounts. Secure cookies get the `__Host-` prefix |
| `AUTH_COOKIE_SAMESITE` | `lax` | `lax` or `strict` |
| `CSRF_TRUSTED_ORIGINS` | empty | Extra origins allowed to send state-changing requests. Same format rules as `CORS_ORIGINS`. Not needed when the console and API share an origin |
| `AUTH_SESSION_LIFETIME_HOURS` / `AUTH_SESSION_IDLE_MINUTES` | `12` / `30` | Absolute and idle session limits |
| `AUTH_LOGIN_RATE_LIMIT` / `AUTH_REGISTER_RATE_LIMIT` / `AUTH_RECOVERY_RATE_LIMIT` | `10` / `5` / `5` | Per client network (IPv4 address or IPv6 /64) per minute, shared by every process through `RATE_LIMIT_BACKEND` ([SCALABILITY.md](SCALABILITY.md)) |
| `AUTH_LOCKOUT_THRESHOLD` / `AUTH_LOCKOUT_MINUTES` | `10` / `15` | Per-account lockout after consecutive failures |
| `AUTH_RESET_TOKEN_MINUTES` / `AUTH_VERIFY_TOKEN_HOURS` | `30` / `48` | One-time link lifetimes (≤ 7 days) |
| `REGISTRATION_OPEN` | `true` (compose: `false`) | Initial value; administrators change it at run time |
| `REQUIRE_EMAIL_VERIFICATION` | `false` | Needs an email provider |
| `PASSWORD_MIN_LENGTH` | `12` | Minimum 8 |
| `ARGON2_TIME_COST` / `ARGON2_MEMORY_COST_KIB` / `ARGON2_PARALLELISM` | `3` / `65536` / `4` | Production floor: t ≥ 2, m ≥ 19456 KiB |

## 6. Email

| Variable | Default | Notes |
|---|---|---|
| `EMAIL_PROVIDER` | `none` | `none`, `smtp` (`file` is development-only and refused in production) |
| `EMAIL_FROM` | none | Required with a provider |
| `PUBLIC_BASE_URL` | none | `https://…` address of the console, used in emailed links. Required with a provider |
| `SMTP_HOST`, `SMTP_PORT` (`587`), `SMTP_USERNAME` | — | |
| `SMTP_PASSWORD` | — | **secret** |
| `SMTP_SECURITY` | `starttls` | `starttls` or `ssl` in production (`none` refused) |
| `SMTP_TIMEOUT` | `10` | Seconds |

## 7. Optional AI layer

| Variable | Default | Notes |
|---|---|---|
| `ANTHROPIC_API_KEY` | none | **secret, billed.** When set, message text (up to `AI_MAX_INPUT_CHARS`) is sent to the provider. Unset: analysis is fully offline |
| `AI_MAX_CALLS_PER_MINUTE` | `30` | All clients together; 0 = no cap |
| `AI_MAX_CALLS_PER_DAY` | `1000` | All clients together, per UTC day; 0 = no cap. Over the cap the rule-based result is returned with a notice |
| `AI_MAX_CALLS_PER_USER_PER_DAY` | `100` | Per signed-in account (per client network without sign-in), per UTC day; 0 = no cap |
| `AI_MAX_INPUT_CHARS` | `20000` | Characters sent per call |

One call reserves one unit of all three budgets at once, or none. With the
`database` rate-limit backend the budgets are shared by every process and
instance; with `memory` they multiply by `WEB_CONCURRENCY` × instances. If the
budget cannot be checked, no AI call is made. The provider client never
retries (`max_retries=0`), so one unit is at most one billed call. Set a
spending limit in the provider's console as well (docs/SCALABILITY.md).

## 8. Build time and tooling

| Variable | Where | Notes |
|---|---|---|
| `VITE_API_BASE_URL` | console build (`frontend/Dockerfile` build arg) | Empty (default): call the API on the console's own origin. A full origin only for a separately hosted API, which then works in anonymous workspace mode only (sign-in is same-origin). **Public**: compiled into the bundle |
| `PHISHGUARD_API_TARGET` | `npm run dev` / `preview` only | Where Vite proxies `/api`; never reaches the browser |
| `TEST_DATABASE_URL`, `TEST_RUNTIME_DATABASE_URL` | test suite | Disposable database whose name contains `test` (owner and runtime role) |
| `POSTGRES_PASSWORD`, `PHISHGUARD_OWNER_PASSWORD`, `PHISHGUARD_APP_PASSWORD` | compose files | **secret**; create the roles on first start |
| `PHISHGUARD_CREATE_TEST_DB` | compose bootstrap | `off` in `docker-compose.prod.yml` |
| `WEB_PORT` | `docker-compose.prod.yml` | Host port on 127.0.0.1 (default 8080) |
| `POSTGRES_PORT`, `PGADMIN_EMAIL`, `PGADMIN_PASSWORD` | `docker-compose.yml` (development) | |

## 9. What production refuses

`APP_ENV=production` stops at startup (and `flask` commands stop) when:

- `SECRET_KEY` is missing, a known placeholder, shorter than 32 characters,
  low in variety, or equal to `DB_IDENTITY_KEY`;
- a database URL (runtime or migration) could connect without TLS
  (`sslmode` disable/allow/prefer), unless `DB_TLS_TERMINATED_LOCALLY`
  applies to a loopback host;
- PostgreSQL history is configured without `DB_IDENTITY_KEY`, or the key is
  malformed;
- history is enabled without a database and `HISTORY_BACKEND=memory` was not
  chosen explicitly; history endpoints are enabled without accounts;
- with accounts: `AUTH_COOKIE_SECURE=false`, or Argon2 below the floor;
- `CORS_ORIGINS` / `CSRF_TRUSTED_ORIGINS` contain a non-https or non-bare
  origin; `PUBLIC_BASE_URL` is not https;
- `EMAIL_PROVIDER=file`, or SMTP without TLS.

At run time, `/health/ready` reports 503 unless the database is reachable,
the schema is current, and row-level security and identity trust are
enforced for the runtime role.
