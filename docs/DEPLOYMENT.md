# Deployment

How to run Phishing Guard outside a developer machine: the supported
topologies, the first deployment, releases, and the production-like local
stack. Settings are in [ENVIRONMENT.md](ENVIRONMENT.md); database procedures
in [DATABASE_OPERATIONS.md](DATABASE_OPERATIONS.md); the component overview
in [ARCHITECTURE.md](ARCHITECTURE.md).

> **Status.** The images, the compose stack and the procedures below are
> validated on disposable CI stacks, including short normal, saturation and
> database-partition load smoke tests. Phishing Guard has **not** been publicly
> deployed, externally audited or benchmarked on the intended hosting platform.
> See [PROJECT_CLOSEOUT.md](PROJECT_CLOSEOUT.md) for the observed outcomes;
> § 8 lists what is still needed.

## 1. What runs in production

| Piece | Artifact | Notes |
|---|---|---|
| API | `Dockerfile` → `gunicorn wsgi:app` | Stateless; scale by instances. Never `run.py` or `flask run` (refused when `APP_ENV=production`) |
| Console | `frontend/Dockerfile` → nginx on 8080 | Static build plus the `/api` proxy. Never the Vite dev server |
| Database | managed PostgreSQL 14+ (17 recommended) | TLS, automated backups, point-in-time recovery, private network |
| Operator jobs | the API image with the owner's URL | Migrations, identity keys, administrators; run once, then exit |
| TLS edge | platform load balancer or reverse proxy | Terminates HTTPS, forwards to the console container |

## 2. Topologies

Sign-in cookies are `__Host-` prefixed (`Secure`, `Path=/`, no `Domain`) and
the CSRF check accepts state-changing requests only from the API's own
origin. **The browser must reach the API on the same origin as the console.**

### A. One origin through the console's nginx (recommended)

```text
Browser ──HTTPS──► TLS edge ──HTTP──► web (nginx :8080) ──► api (Gunicorn :8000) ──TLS──► PostgreSQL
                  phishguard.example    /        → console files
                                        /api/*   → API
                                        /health* → API
```

- Build the console with `VITE_API_BASE_URL` empty (the default).
- `TRUSTED_PROXY_COUNT=1`: nginx replaces `X-Forwarded-For` with the address
  it sees. If the TLS edge is a separate proxy, configure nginx's
  `set_real_ip_from` / `real_ip_header` for the edge's address range (see the
  comment in `frontend/nginx/default.conf`), so nginx and the API rate-limit
  real clients instead of the load balancer.
- `CORS_ORIGINS` and `CSRF_TRUSTED_ORIGINS` stay empty.
- The upstream name `api:8000` in `default.conf` must resolve to the API
  service on your platform (edit it if the service is named differently).

### B. Console on a CDN or another domain

Serve the static build from the CDN and route `/api/*` and `/health*` on the
**same hostname** to the API (CDN path rules, or a small proxy). The browser
still sees one origin. Count every proxy that appends `X-Forwarded-For` in
`TRUSTED_PROXY_COUNT`, and make sure clients cannot reach the API directly
(otherwise they can forge the header).

### C. API on a separate origin (limited)

`VITE_API_BASE_URL=https://api.example` plus `CORS_ORIGINS=https://console.example`
works only in **anonymous workspace mode** (`AUTH_ENABLED=false`): sign-in is
never cross-origin, and production refuses history endpoints without
accounts. The console shows a warning in this configuration. Use A or B for
a product with accounts.

## 3. First deployment

Do each step in order. Steps 1–4 involve production credentials and must be
done by the operator who owns the hosting account.

1. **Database.** Create a managed PostgreSQL instance with TLS enforced,
   private networking, automated backups and point-in-time recovery. Note its
   CA certificate for `verify-full`.
2. **Roles and database.** As the instance's administrative user, run the
   bootstrap with the test database switched off:
   ```bash
   psql "host=DB_HOST dbname=postgres user=ADMIN sslmode=verify-full sslrootcert=ca.pem" \
        -v owner_password="$PHISHGUARD_OWNER_PASSWORD" \
        -v app_password="$PHISHGUARD_APP_PASSWORD" \
        -v create_test_db=off \
        -f docker/postgres/initdb/phishguard-bootstrap.psql
   ```
   The script was verified with a PostgreSQL 17 superuser. Managed services
   give their administrative user `CREATEROLE`/`CREATEDB` but not superuser;
   if a statement is refused, apply the same grants with the provider's
   documented equivalent. Do not give `phishguard_app` more than the script
   does. Never grant either role `BYPASSRLS` or superuser.
3. **Secrets** in the platform's secret store (generate each separately):
   `SECRET_KEY` (48+ characters), `DB_IDENTITY_KEY` (different from
   `SECRET_KEY`), the two role passwords, and optional
   `ANTHROPIC_API_KEY` / `SMTP_PASSWORD`. The runtime URL goes only to the
   API; the owner URL only to the operator job.
4. **Migrations and identity key** (operator job, image entrypoint replaced):
   ```bash
   flask --app wsgi db upgrade --sql > review.sql   # optional: review the SQL first
   flask --app wsgi db upgrade
   flask --app wsgi db identity-key install
   ```
   Environment: `APP_ENV=production`, `MIGRATION_DATABASE_URL` (owner),
   `DATABASE_URL` (runtime), `SECRET_KEY`, `DB_IDENTITY_KEY`,
   `DB_IDENTITY_KEY_ID`, `DB_SSLMODE=verify-full`, and the CA path in the
   URLs (`?sslrootcert=/path/ca.pem`).
5. **API service** from the API image: runtime `DATABASE_URL`, `SECRET_KEY`,
   `DB_IDENTITY_KEY(_ID)`, `DB_SSLMODE=verify-full`, `TRUSTED_PROXY_COUNT`,
   `STORE_ANALYSIS_HISTORY` / `ENABLE_HISTORY_ENDPOINTS` as needed. Liveness
   probe `GET /health`, readiness probe `GET /health/ready`. Allow 30 s for
   graceful shutdown. Read-only root filesystem with a writable `/tmp`.
6. **Console service** from the console image behind the TLS edge; health
   probe `GET /healthz`.
7. **Administrator:** `flask --app wsgi users create-admin --email …` in the
   operator job (prompts for the password, or `--password-stdin`).
8. **Verify:**
   - `GET https://…/health/ready` returns 200 with `row_security` and
     `identity_trust` both `enforced`;
   - `flask --app wsgi db status` shows `transport: verified`;
   - the console loads, sign-in works, an analysis appears in history;
   - response headers include the CSP and HSTS (`curl -sI https://…/`);
   - the database is not reachable from the internet.

## 4. Releases

The release gates, version rules and the operator sign-off for each release
are in [RELEASE_CHECKLIST.md](RELEASE_CHECKLIST.md). The current release
candidate is `1.0.0-rc.1` (the `VERSION` file); it has not been deployed.

1. Back up (or confirm a recent restorable backup / PITR window).
2. Build and test the images in CI; deploy by image digest.
3. **Releases without migrations:** roll the API and console out normally.
4. **Releases with migrations need a short maintenance window.** Readiness
   reports `schema: outdated` whenever the applied revision differs from the
   code's, in either direction, so old instances become unready as soon as
   the new migration runs. Order: stop or drain traffic → run `db upgrade`
   (one transaction; on error nothing changes) → roll out the new image →
   check readiness → reopen traffic. Zero-downtime schema changes
   (expand/contract) are not implemented.
5. **Rollback:** redeploy the previous image digest. If the release migrated
   the schema, either restore the pre-release backup into a new database or
   run `flask db downgrade <previous revision>` after reading its guard
   conditions in [DATABASE_OPERATIONS.md](DATABASE_OPERATIONS.md).
6. **Confirm what is running** after a deploy or a rollback:
   `phishguard_build_info{version="…"}` on every instance's `/metrics`, and
   `flask --app wsgi db status` for the schema revision.

## 5. Sizing

- Gunicorn: `WEB_CONCURRENCY` workers × `GUNICORN_THREADS` threads (default
  2 × 4). Start with workers = vCPUs and keep the default threads.
- Memory: about 100 MiB per worker plus 64 MiB per concurrent Argon2 hash
  (`ARGON2_MEMORY_COST_KIB`). The default 2 × 4 fits in 1 GiB.
- Database connections: instances × workers × (`DB_POOL_SIZE` +
  `DB_MAX_OVERFLOW`) (default 2 × 10 = 20 per instance) must stay below the
  server's limit, leaving room for operator jobs. Do not put PgBouncer in
  front with the default settings: it refuses the application's
  connections ([SCALABILITY.md § 4.1](SCALABILITY.md#41-connection-poolers-pgbouncer)).
  Lower the pool sizes or add database capacity instead.
- Rate limits and AI budgets are shared by every worker and instance through
  PostgreSQL, and fail closed (`RATE_LIMIT_FAILURE_MODE=closed`). The nginx
  limits apply per nginx instance. Still set the AI provider's own spending
  limit as the outer cap. See [SCALABILITY.md](SCALABILITY.md).
- `METRICS_TOKEN` (32+ random characters, different from `SECRET_KEY`)
  enables `/metrics` on the API port for your Prometheus. nginx never
  proxies it ([OBSERVABILITY.md](OBSERVABILITY.md)).

Short load runs on a CI runner are recorded in
[PERFORMANCE.md](PERFORMANCE.md). Run the manual benchmark against the
configuration you intend to launch before choosing instance sizes; no
production capacity is claimed.

## 6. The production-like local stack

`docker-compose.prod.yml` runs the same images with `APP_ENV=production` and
every production check on: PostgreSQL accepts only TLS connections, the API
connects with `verify-full` as the runtime role, the owner credentials exist
only in the one-off `migrate` container, and the console is served on
`http://127.0.0.1:8080` only. It is a test environment, not a hosting setup:
one machine, a throwaway certificate authority, no backups.

Requirements: Docker Engine with Compose v2, `openssl`, `sh`.

```bash
sh docker/tls/generate-local-certs.sh        # Git Bash: MSYS_NO_PATHCONV=1 sh …
cp .env.production.example .env.production  # fill in every required value
export COMPOSE_FILE=docker-compose.prod.yml   # or pass -f each time
dc="docker compose --env-file .env.production"

$dc build
$dc up -d --wait postgres
$dc --profile ops run --rm migrate flask --app wsgi db upgrade
$dc --profile ops run --rm migrate flask --app wsgi db identity-key install
$dc up -d --wait
$dc --profile ops run --rm migrate flask --app wsgi users create-admin --email you@example.com
```

Open `http://localhost:8080` (browsers treat `localhost` as a secure
context, so the `Secure` sign-in cookie works without TLS here).

| Task | Command |
|---|---|
| Logs | `$dc logs -f api web` |
| Database status | `$dc exec api flask --app wsgi db status` |
| Readiness | `curl -s http://localhost:8080/health/ready` |
| Stop (keep data) | `$dc down` |
| Delete everything, including the database volume | `$dc down --volumes` |
| New certificates | delete `docker/tls/local/` and rerun the script (valid 30 days) |

`.github/scripts/compose-smoke-test.sh` performs exactly these steps in CI
and then checks the controls from outside; read it for the expected results.

Development keeps using `docker-compose.yml` (database only, ports on
127.0.0.1) with `python run.py` and `npm run dev`; see the README.

## 7. What CI verifies on every push

From `.github/workflows/ci.yml` (no deployment, no repository secrets, token
limited to `contents: read`):

- backend suite against PostgreSQL 17 (fails if any test is skipped);
  migrations upgrade → drift check → downgrade to base → upgrade on an empty
  database; `pip-audit` of both lock files;
- frontend tests, type check, lint, production build, `npm audit`;
- whitespace check and a gitleaks scan of the full history;
- hadolint; both images built; the production-like stack started and checked:
  plaintext database connections refused, readiness with row-level security
  and identity trust enforced, non-root read-only containers, console headers
  and SPA routing, sign-in, CSRF rejection, history, shared rate limits in
  fail-closed mode, `/metrics` (token required, not proxied), nginx rate
  limiting, graceful shutdown;
- a backup, encrypted restore and verification rehearsal against a scratch
  PostgreSQL ([DISASTER_RECOVERY.md](DISASTER_RECOVERY.md));
- load smoke tests (`loadtest/run.sh`, about 3 minutes, at most 15 simulated
  clients, fake AI provider): a normal mix, per-IP saturation and a 30 s
  database partition, each checked for uncontrolled errors, AI budget
  overruns and latency bounds ([PERFORMANCE.md](PERFORMANCE.md)).

Two more workflows run only on their own runners, with throwaway settings:
- `.github/workflows/benchmark.yml`: every load profile and fault, started
  by hand or by a commit to `development` whose message contains
  `[benchmark]` ([PERFORMANCE.md](PERFORMANCE.md));
- `.github/workflows/pgbouncer.yml`: the PostgreSQL suite and the pooler
  probes through a throwaway PgBouncer, when the database layer changes
  ([SCALABILITY.md § 4.1](SCALABILITY.md#41-connection-poolers-pgbouncer)).

## 8. Before a public launch (not done here)

These need a hosting account, a domain, money or a decision by the owner:

- hosting account, domain and TLS certificate (see the hosting proposal in
  [HOSTING.md](HOSTING.md));
- managed PostgreSQL with backups and PITR, and a **tested restore** of that
  platform's backups (the scripts in `scripts/backup/` are rehearsed locally
  and in CI only, see [DISASTER_RECOVERY.md](DISASTER_RECOVERY.md));
- production secrets generated and stored in the platform's secret store;
- a Prometheus (or compatible) scraper and alerting on readiness, error
  rate, latency, database connections and AI spend (recommended rules in
  [OBSERVABILITY.md](OBSERVABILITY.md)); log retention that matches the
  privacy policy;
- a privacy policy and terms (analyzed messages are personal data; Saudi
  PDPL applies to Saudi users), and a decision on the AI layer (text leaves
  your infrastructure when it is enabled);
- a load test of the production configuration (the manual benchmark on the
  target platform), and an external security review or penetration test.
