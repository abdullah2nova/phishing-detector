# Database Setup

PostgreSQL is **optional for local development**. Without `DATABASE_URL` the API
keeps history in memory, exactly as before. Set it up when you want history
that survives restarts, or to run the PostgreSQL integration tests.

Each setup below ends with the same result:

| Object | Purpose |
|---|---|
| role `phishguard_owner` | owns the schema, runs migrations (`MIGRATION_DATABASE_URL`) |
| role `phishguard_app` | runtime: `SELECT`, `INSERT`, `DELETE` only (`DATABASE_URL`) |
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
```

If a password contains URL-reserved characters (`@ : / ? # %`), percent-encode
it. The generator above only produces URL-safe characters.

Only PostgreSQL URLs are accepted. `postgres://` and `postgresql://` are
normalized to the psycopg 3 driver. An invalid URL stops startup with an
error that names the setting but never prints the URL.

## Create the schema

```bash
flask --app wsgi db upgrade      # as MIGRATION_DATABASE_URL (owner)
flask --app wsgi db status       # as DATABASE_URL (runtime role)
```

Expected status output:

```text
database:  127.0.0.1:5432/phishguard (PostgreSQL 17.x)
schema:    ok (applied 0001_analysis_history, expected 0001_analysis_history)
```

Start the API as usual (`python run.py`). Startup logs
`history_backend_selected` with `"history_backend": "postgresql"` and
`database_connected`. `GET /health/ready` returns
`{"status":"ready","checks":{"database":"ok","schema":"ok"}}`, and
`/api/stats` reports `"storage": {"backend": "postgresql", "persistent": true, ...}`.
The web console stops showing the "resets on restart" notice.

## Run the PostgreSQL integration tests

```bash
# Owner role on the disposable test database (the suite drops and recreates its tables)
export TEST_DATABASE_URL=postgresql://phishguard_owner:OWNER_PASSWORD@127.0.0.1:5432/phishguard_test
python -m pytest -v
```

- The suite refuses any database whose name lacks `test`.
- Without `TEST_DATABASE_URL`, the 38 PostgreSQL tests are skipped and
  everything else still runs.
- `pytest` never reads `DATABASE_URL`: `tests/conftest.py` removes it, so tests
  cannot touch your application data.

## Production checklist

- [ ] Managed or self-hosted PostgreSQL 14+ with automated backups (see operations).
- [ ] `DATABASE_URL` uses the **runtime** role; `MIGRATION_DATABASE_URL` is
      set only where migrations run (CI/CD job), never in the web process.
- [ ] TLS: `DB_SSLMODE` defaults to `require` in production. Prefer
      `?sslmode=verify-full&sslrootcert=...` in the URL; a URL value always wins.
- [ ] Run `flask db upgrade` before starting the new release. Route traffic
      with `/health/ready`, and use `/health` for liveness.
- [ ] Size the pool: `(DB_POOL_SIZE + DB_MAX_OVERFLOW) × processes` must
      stay below the server's `max_connections` minus a reserve for admin
      sessions.
- [ ] `STORE_ANALYSIS_HISTORY` and `ENABLE_HISTORY_ENDPOINTS` stay `false`
      until the endpoints are behind authentication.

## Troubleshooting

| Symptom | Cause / fix |
|---|---|
| `DATABASE_URL must be a PostgreSQL URL` at startup | An old `.env` still has `sqlite:///...`. Replace it or clear it |
| `/health/ready` → `"database": "unavailable"` | Server down, wrong host or port, or auth failure. The log event `database_unavailable` names `host:port/db` and the error type |
| `/health/ready` → `"schema": "missing"` or `"outdated"` | Run `flask --app wsgi db upgrade` |
| `permission denied to create extension "pg_trgm"` | Migrations must run as the database owner (`MIGRATION_DATABASE_URL`) |
| `PhishGuard requires a UTF8 database` | Recreate the database with `ENCODING 'UTF8' TEMPLATE template0` |
| Search ignores case only for ASCII | The database uses a byte-oriented locale. Use a UTF-8 locale or the `builtin C.UTF-8` provider |
