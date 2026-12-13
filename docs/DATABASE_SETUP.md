# Database Setup

PostgreSQL is **optional for local development**. Without `DATABASE_URL` the API
keeps history in memory, exactly as before. Set it up when you want history
that survives restarts, or to run the PostgreSQL integration tests.

Each setup below ends with the same result:

| Object | Purpose |
|---|---|
| role `phishguard_owner` | owns the schema, runs migrations (`MIGRATION_DATABASE_URL`) |
| role `phishguard_app` | runtime (`DATABASE_URL`): reads and adds rows, never changes the schema. After migration `0003` it cannot delete analyses, and row-level security limits it to the rows its verified identity may see |
| database `phishguard` | application data |
| database `phishguard_test` | disposable, for automated tests only (`TEST_DATABASE_URL`) |

Requirements: PostgreSQL 14 or newer, a UTF-8 database, and the bundled
`pg_trgm` extension (part of every standard distribution and managed service).

## 0. Choose passwords

Generate two strong passwords and keep them in your git-ignored `.env` (copy
`.env.example`). Never commit them.

```bash
python -c "import secrets; print(secrets.token_urlsafe(24))"   # run twice
```

## Option A: Docker Compose (recommended for day-to-day work)

```bash
cp .env.example .env
# In .env set POSTGRES_PASSWORD, PHISHGUARD_OWNER_PASSWORD, PHISHGUARD_APP_PASSWORD
docker compose up -d postgres
docker compose ps            # wait for "healthy"
```

- The first start runs `docker/postgres/initdb/01-phishguard.sh`, which creates
  the roles and both databases with the passwords from `.env`.
- Data lives in the named volume `phishguard-pgdata`. `docker compose down`
  keeps it; only `docker compose down -v` deletes it.
- The port binds to `127.0.0.1` only. Change `POSTGRES_PORT` if 5432 is taken.
- Optional pgAdmin: set `PGADMIN_EMAIL` and `PGADMIN_PASSWORD`, then
  `docker compose --profile tools up -d` and open http://127.0.0.1:5050.
- The init script runs only for an empty volume. To re-bootstrap, back up
  first, then remove the volume.

## Option B: Native PostgreSQL install

Install PostgreSQL 17, for example from the EDB installer on Windows,
`brew install postgresql@17` on macOS, or `apt install postgresql` on Linux.
Then run the bootstrap script as a superuser. The script is idempotent:
existing roles keep their passwords.

```bash
psql -h 127.0.0.1 -U postgres -d postgres \
     -v owner_password="$PHISHGUARD_OWNER_PASSWORD" \
     -v app_password="$PHISHGUARD_APP_PASSWORD" \
     -f docker/postgres/initdb/phishguard-bootstrap.psql
```

## Option C: Portable, no admin rights (Windows)

This is how the integration tests were run during development.

1. Download the "binaries" zip for PostgreSQL 17 from the
   [EDB download page](https://www.enterprisedb.com/download-postgresql-binaries).
   Extract it into an empty folder, for example `C:\pg17`.
2. Initialize and start a private cluster. Nothing is installed and no
   service is created:

   ```bash
   C:/pg17/pgsql/bin/initdb.exe -D C:/pgdata -U postgres --pwprompt -A scram-sha-256 \
       -E UTF8 --locale-provider=builtin --builtin-locale=C.UTF-8 --locale=C
   C:/pg17/pgsql/bin/pg_ctl.exe -D C:/pgdata -l C:/pgdata.log \
       -o "-p 55432 -c listen_addresses=localhost" start
   ```

3. Run the bootstrap from Option B with `-p 55432`.
4. Stop it with `pg_ctl -D C:/pgdata stop`. Delete both folders to remove
   everything.

## Configure the application

In `.env` (both `flask` and `python run.py` load it):

```ini
DATABASE_URL=postgresql://phishguard_app:APP_PASSWORD@127.0.0.1:5432/phishguard
MIGRATION_DATABASE_URL=postgresql://phishguard_owner:OWNER_PASSWORD@127.0.0.1:5432/phishguard
# Identity trust (migration 0004): python -c "import secrets; print(secrets.token_urlsafe(32))"
DB_IDENTITY_KEY=GENERATED_KEY
DB_IDENTITY_KEY_ID=k1
```

`DB_IDENTITY_KEY` signs every database identity and account change
([IDENTITY_TRUST.md](IDENTITY_TRUST.md)). Generate your own; never copy one
from documentation or another environment. Without it, sign-in and the
workspace history are refused by the database (production refuses to
start).

If a password contains URL-reserved characters (`@ : / ? # %`), percent-encode
it. The generator above only produces URL-safe characters.

Only PostgreSQL URLs are accepted. `postgres://` and `postgresql://` are
normalized to the psycopg 3 driver. An invalid URL stops startup with an
error that names the setting but never prints the URL.

## Create the schema

```bash
flask --app wsgi db upgrade                  # as MIGRATION_DATABASE_URL (owner)
flask --app wsgi db identity-key install     # as the owner: stores DB_IDENTITY_KEY's HMAC pads
flask --app wsgi db status                   # as DATABASE_URL (runtime role)
```

Expected status output:

```text
database:  127.0.0.1:5432/phishguard (PostgreSQL 17.x)
schema:    ok (applied 0006_rate_limit_window_race, expected 0006_rate_limit_window_race)
row security: enforced (see docs/ROW_LEVEL_SECURITY.md)
identity trust: enforced (see docs/IDENTITY_TRUST.md)
```

`identity trust` must read `enforced` too. `no_key`, `key_not_installed` and
`key_mismatch` point at the key configuration; `weak` means the connected role
can write the identity tables or read password hashes (the owner, for
example). See [IDENTITY_TRUST.md](IDENTITY_TRUST.md), section 7.

`row security` must read `enforced`. `bypassed` means the role is a superuser
or has `BYPASSRLS`, or row-level security is off on a history table (as it is
before migration `0003`). `weak` means the role owns the tables, or can still
update, delete or truncate them. `missing` means the tables do not exist yet.
See [ROW_LEVEL_SECURITY.md](ROW_LEVEL_SECURITY.md), section 11.

Start the API as usual (`python run.py`). Startup logs
`history_backend_selected` with `"history_backend": "postgresql"` and
`database_connected`, then `database_row_security` with `"reason": "enforced"`.
`GET /health/ready` returns
`{"status":"ready","checks":{"database":"ok","schema":"ok"}}` (with
`DB_REQUIRE_ROW_SECURITY=true`, the production default, also
`"row_security":"enforced"` and `"identity_trust":"enforced"`), and
`/api/stats` reports `"storage": {"backend": "postgresql", "persistent": true, ...}`.
The web console stops showing the "resets on restart" notice.

With the database configured, sign-in is on by default (`AUTH_ENABLED` unset),
and the console opens on a sign-in page. Create the first administrator:

```bash
flask --app wsgi users create-admin --email security-lead@example.com   # as the owner; prompts for the password
```

For a single-user local setup without accounts, set `AUTH_ENABLED=false`
instead. Accounts and their configuration: [AUTHENTICATION.md](AUTHENTICATION.md)
and [ACCOUNT_OPERATIONS.md](ACCOUNT_OPERATIONS.md).

## Run the PostgreSQL integration tests

```bash
# Owner role on the disposable test database (the suite drops and recreates its tables)
export TEST_DATABASE_URL=postgresql://phishguard_owner:OWNER_PASSWORD@127.0.0.1:5432/phishguard_test
# Runtime role on the SAME test database: the application and the row-level
# security tests connect as this role, never as the owner
export TEST_RUNTIME_DATABASE_URL=postgresql://phishguard_app:APP_PASSWORD@127.0.0.1:5432/phishguard_test
python -m pytest -v
```

- The suite refuses any database whose name lacks `test`.
- `TEST_RUNTIME_DATABASE_URL` must name the same host, port and database as
  `TEST_DATABASE_URL`, with a different role. Without it, the row-level
  security suite (`tests/test_row_level_security.py`) and the identity trust
  suite (`tests/test_identity_trust.py`) are skipped and the other
  PostgreSQL tests connect as the owner, which row-level security also
  constrains but which could switch it off. Set both to test what production
  runs.
- Without `TEST_DATABASE_URL`, the 237 PostgreSQL tests are skipped and
  everything else still runs.
- `pytest` never reads `DATABASE_URL`: `tests/conftest.py` removes it, so tests
  cannot touch your application data.

## Production checklist

- [ ] Managed or self-hosted PostgreSQL 14+ with automated backups (see operations).
- [ ] `DATABASE_URL` uses the **runtime** role; `MIGRATION_DATABASE_URL` is
      set only where migrations run (CI/CD job), never in the web process.
- [ ] TLS: `DB_SSLMODE` defaults to `require` in production, and production
      refuses `disable`, `allow` and `prefer` in either database URL. Prefer
      `?sslmode=verify-full&sslrootcert=...` in the URL; a URL value always wins.
      Migrations apply `DB_SSLMODE` too. `flask db status` must show
      `transport: verified` ([ENCRYPTION.md](ENCRYPTION.md) § 5.2).
- [ ] Run `flask db upgrade` before starting the new release. Route traffic
      with `/health/ready`, and use `/health` for liveness.
- [ ] Size the pool: `(DB_POOL_SIZE + DB_MAX_OVERFLOW) × processes` must
      stay below the server's `max_connections` minus a reserve for admin
      sessions.
- [ ] Sign-in stays enabled whenever `ENABLE_HISTORY_ENDPOINTS` is on (production
      refuses to start otherwise). Create the first administrator with
      `flask users create-admin`, and set `SECRET_KEY`, `PUBLIC_BASE_URL` and
      the email settings (see the production checklist in
      [SECURITY.md](SECURITY.md)).
- [ ] Migrations `0002` and `0003` ran with `DB_RUNTIME_ROLE` naming the
      runtime role, so the tables carry its grants (`flask db upgrade --sql`
      shows them).
- [ ] `flask db status` shows `row security: enforced` and
      `identity trust: enforced`, and `DB_REQUIRE_ROW_SECURITY` is not
      switched off, so `/health/ready` fails if that ever changes.
- [ ] `DB_IDENTITY_KEY` / `DB_IDENTITY_KEY_ID` come from the secret store, are
      set in the web process, and the key is installed
      (`flask db identity-key status`). Rotation: IDENTITY_TRUST.md § 6.
- [ ] Account commands (`flask users …`, `flask auth cleanup`) run where
      `MIGRATION_DATABASE_URL` is available, not from the web process.
- [ ] The runtime role is not a superuser, has no `BYPASSRLS`, owns no table
      and is not a member of the owner role
      ([ROW_LEVEL_SECURITY.md](ROW_LEVEL_SECURITY.md), section 11).
- [ ] Retention purges (`flask history purge`) run where
      `MIGRATION_DATABASE_URL` is available, not from the web process.

## Troubleshooting

| Symptom | Cause / fix |
|---|---|
| `DATABASE_URL must be a PostgreSQL URL` at startup | An old `.env` still has `sqlite:///...`. Replace it or clear it |
| `/health/ready` → `"database": "unavailable"` | Server down, wrong host or port, or auth failure. The log event `database_unavailable` names `host:port/db` and the error type |
| `/health/ready` → `"schema": "missing"` or `"outdated"` | Run `flask --app wsgi db upgrade` |
| `permission denied to create extension "pg_trgm"` | Migrations must run as the database owner (`MIGRATION_DATABASE_URL`) |
| `PhishGuard requires a UTF8 database` | Recreate the database with `ENCODING 'UTF8' TEMPLATE template0` |
| `row security: bypassed` | Migration `0003` has not run (`flask --app wsgi db upgrade`), or `DATABASE_URL` names a superuser or a `BYPASSRLS` role (point it at the runtime role) |
| `row security: weak` | `DATABASE_URL` names the owner role, or the runtime role was granted `UPDATE`, `DELETE` or `TRUNCATE` on history. Use the runtime role, and re-run the grants in migration `0003` |
| `row security: missing` | The schema has not been migrated: `flask --app wsgi db upgrade` |
| History looks empty, or saving an analysis fails with `STORAGE_UNAVAILABLE` | A connection reached the database without an identity context, for example code that opens its own connection instead of using `Database.session()`. Row-level security then shows no rows and refuses inserts. See ROW_LEVEL_SECURITY.md, section 6 |
| `flask history purge` refuses to run | The purge deletes as the owner role. Set `MIGRATION_DATABASE_URL` |
| `identity trust: no_key` / `key_not_installed` / `key_mismatch` | Set `DB_IDENTITY_KEY`; run `flask --app wsgi db identity-key install` as the owner; or configure the key that `flask --app wsgi db identity-key status` reports as matching |
| Sign-in or registration answers 503 `STORAGE_UNAVAILABLE`, log `identity_call_refused` | The database refused a capability: the key is missing, retired or different from the installed one. Check `flask --app wsgi db status` |
| `Account commands must connect as the schema owner` | `flask users …` needs `MIGRATION_DATABASE_URL` (migration 0004 removed the runtime role's write access to accounts) |
| An owner-role `DELETE` or `UPDATE` on analyses affects 0 rows | Row-level security applies to the owner too. Run `SET LOCAL phishguard.access = 'maintenance';` first, inside the transaction |
| Search ignores case only for ASCII | The database uses a byte-oriented locale. Use a UTF-8 locale or the `builtin C.UTF-8` provider |
