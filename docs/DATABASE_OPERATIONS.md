# Database Operations

Runbook for the PostgreSQL history store. Architecture and schema:
[DATABASE.md](DATABASE.md). First-time setup: [DATABASE_SETUP.md](DATABASE_SETUP.md).

All commands run from the project root. `flask` loads `.env` automatically;
in CI or production, export the variables instead.

| Command | Purpose |
|---|---|
| `flask --app wsgi db upgrade [REV] [--sql]` | apply migrations (default `head`); `--sql` prints SQL for review |
| `flask --app wsgi db downgrade REV` | revert (guarded: refuses to drop stored history) |
| `flask --app wsgi db revision -m MSG [--autogenerate]` | draft a new migration |
| `flask --app wsgi db current` | applied vs. expected revision |
| `flask --app wsgi db check` | non-zero exit if models and schema drifted |
| `flask --app wsgi db status` | connectivity, schema state, size estimate, pool counters |
| `flask --app wsgi history purge [--older-than-days N] [--yes]` | retention purge (dry run by default) |

Migrations connect with `MIGRATION_DATABASE_URL` (owner role) when set,
otherwise `DATABASE_URL`. Plain `alembic upgrade head` works too.

## 1. Migration workflow

**Changing the schema:**

1. Edit `app/db/models.py`.
2. Run `flask --app wsgi db revision -m "describe change" --autogenerate` against
   a development database at head.
3. Review the generated file in `migrations/versions/`. Autogenerate does not
   see CHECK constraint changes, renames or data moves; add those by hand.
   Name every object with `op.f("...")` so the naming convention is not
   applied twice.
4. Make it safe for a populated table:
   - Add columns as `NULL`, or with a constant default.
   - Build large indexes with `postgresql_concurrently=True` inside
     `with op.get_context().autocommit_block():`.
   - Never drop or rewrite data without a guard like the one in `0001`.
5. Write `downgrade()` whenever reversal cannot lose data. If it can, guard it.
6. Verify locally:

   ```bash
   flask --app wsgi db upgrade
   flask --app wsgi db check
   python -m pytest   # with TEST_DATABASE_URL set
   ```

   The PostgreSQL suite also re-checks drift, constraint and index names,
   idempotent upgrades, and the empty-schema round trip.

**Deploying:**

1. Take or confirm a recent backup.
2. Run `flask db upgrade` as a one-off job with the owner role. It fails fast
   on locks (`lock_timeout` 10 s) and can be re-run safely.
3. Deploy the new app version. Readiness (`/health/ready`) stays 503 with
   `"schema": "outdated"` until the schema matches the code, so traffic only
   reaches instances whose schema is current.
4. Prefer expand/contract changes: add first, backfill, switch the code,
   remove in a later release. Old and new code can then run side by side.

**Rolling back:** roll back the application first. Downgrade the schema only
when the migration's downgrade is non-destructive.
`flask db downgrade base` refuses while `analyses` holds rows. Only after a
verified backup, and only if the data should really be discarded, re-run with
`ALLOW_DESTRUCTIVE_DOWNGRADE=1`.

## 2. Backups and restore

Backups contain analyzed messages, so treat them as personal data:
- Encrypt them at rest.
- Restrict access to them.
- Expire them on the same schedule as `HISTORY_RETENTION_DAYS`.

Never put them in the repository; `backups/` and `*.dump` are git-ignored.

```bash
# Logical backup (custom format: compressed, selective restore)
pg_dump -h HOST -U phishguard_owner -d phishguard -Fc -f backups/phishguard-$(date +%F).dump

# Inspect
pg_restore --list backups/phishguard-YYYY-MM-DD.dump

# Restore into a NEW database, verify, then switch over
createdb -h HOST -U postgres -O phishguard_owner -E UTF8 -T template0 phishguard_restored
pg_restore -h HOST -U phishguard_owner -d phishguard_restored --no-owner --exit-on-error backups/phishguard-YYYY-MM-DD.dump
```

Restore into a fresh database rather than over the live one. Verify, then
point `DATABASE_URL` at it. Verified during development: dump, then restore
into a new database, gave identical analysis, finding and indicator counts,
migration revision and constraints.

For production, use the managed service's point-in-time recovery, or
continuous WAL archiving (pgBackRest or WAL-G). Keep `pg_dump` for portable
copies, and test a restore at least monthly.

**Docker volume:** `docker compose exec postgres pg_dump -U postgres -Fc phishguard > backups/phishguard.dump`

## 3. Retention and erasure

Nothing is deleted automatically. The policy is explicit and operator-driven.

```bash
flask --app wsgi history purge --older-than-days 90          # dry run: prints how many would go
flask --app wsgi history purge --older-than-days 90 --yes    # deletes in batches of 1,000
```

- Without `--older-than-days`, the purge uses `HISTORY_RETENTION_DAYS`, and
  refuses to run when that is 0.
- Each batch is its own short transaction; an interrupted purge can be
  resumed.
- Findings and indicators are removed by `ON DELETE CASCADE`.
- A structured `history_purged` log event records the count, cutoff and
  retention period (never content).
- Schedule it with cron or a CI job if you adopt a fixed policy, and expire
  backups on the same schedule.

**Erasing one record** (e.g. a data-subject request), as the owner role:

```sql
DELETE FROM analyses WHERE id = '6f1c...'::uuid;   -- cascades to findings and indicators
```

Then let backups age out, or re-take them.

## 4. Monitoring

| Signal | Where |
|---|---|
| Liveness | `GET /health` → `{"status":"ok"}`; never touches the database |
| Readiness | `GET /health/ready` → 200 `ready` or 503 `not_ready` with `database: unavailable` or `schema: missing/outdated` |
| Startup diagnosis | log events `history_backend_selected`, `database_connected` or `database_unavailable` or `database_schema_not_current` (include `host:port/db`, never credentials) |
| Write failures | `history_store_failed` with `error_type` and `sqlstate`; the analysis still returns 200 |
| Slow queries | set `DB_SLOW_QUERY_MS=200` → `slow_query` events with `duration_ms` and the SQL text (placeholders only, never parameters) |
| Pool | `flask db status` → `size / checked_out / checked_in / overflow` |
| Server side | `pg_stat_activity` (look for `application_name = 'phishguard'`); enable `pg_stat_statements` for per-query totals |

**Investigating a slow query:**

1. Find the statement in the `slow_query` log, or in `pg_stat_statements`.
2. Run `EXPLAIN (ANALYZE, BUFFERS)` on it with representative values, on a
   copy of production data or the synthetic load described in DATABASE.md.
3. A `Seq Scan` on `analyses` for a page query means a missing or unused
   index. Check `ANALYZE` freshness (`pg_stat_user_tables.last_autoanalyze`).
4. Index-only scans need a current visibility map. Autovacuum normally
   maintains it; after bulk loads run `VACUUM (ANALYZE)`.

**Routine maintenance:** autovacuum handles normal load. After a large purge
run `VACUUM (ANALYZE) analyses, url_findings, detection_indicators`. Use
`VACUUM FULL` or `pg_repack` only to reclaim disk, and only in a maintenance
window.

## 5. Outage recovery

| Situation | What happens | What to do |
|---|---|---|
| Database unreachable at startup | App starts; `database_unavailable` logged; readiness 503 | Fix connectivity; no restart needed, because the pool reconnects (`pool_pre_ping`) |
| Database lost while running | Analyses still return 200 (not saved, `history_store_failed` logged); history and stats return 503 `STORAGE_UNAVAILABLE` | Restore the service; the next request reconnects |
| Schema behind the code | Readiness 503 `schema: outdated`; writes may fail | Run `flask db upgrade` |
| Pool exhausted | Requests wait up to `DB_POOL_TIMEOUT`, then 503 | Check `flask db status` and `pg_stat_activity`; raise the pool or find long transactions |
| Corruption or data loss | — | Restore the latest verified backup into a new database (section 2) |

Analyses made during an outage are not queued for later storage. That is
deliberate: no unbounded in-process buffer holding personal data. Clients
still receive their results.

## 6. Security operations

- **Least privilege** is verified against a live server. `phishguard_app`
  can `SELECT`, `INSERT` and `DELETE`, and is denied `UPDATE`, `TRUNCATE`,
  `DROP`, `ALTER`, `CREATE TABLE` and `CREATE EXTENSION`.
- **Optional hardening:**
  - Revoke the runtime role's write access to the migration bookkeeping table:
    `REVOKE INSERT, DELETE ON alembic_version FROM phishguard_app;`
  - On a dedicated server, revoke `CONNECT` on the `postgres` maintenance
    database from `PUBLIC`.
- **Rotating passwords:**
  1. `ALTER ROLE phishguard_app PASSWORD '...'` (as a superuser, from a psql
     session with history disabled).
  2. Update the secret store or `.env`, then restart.
  3. Rotate the owner role on the same schedule.
- **TLS:** production defaults to `sslmode=require`. Prefer `verify-full` with
  the provider's CA bundle in the URL.
- **No secrets in logs:** URLs are never logged, driver errors carry no bound
  parameters, and log fields are allow-listed.

## 7. Scaling: deferred work

Measured on 200k analyses (DATABASE.md, section 4), every list and search is
index-bounded. Exact totals and full-history statistics are linear. When they
become noticeable:

1. **Statistics:** cache `/api/stats` for 30–60 s, or maintain a
   `daily_stats(day, analysis_type, risk_level, count, score_sum)` rollup
   that the purge job also updates.
2. **Exact totals:** return `total` capped (e.g. "10,000+") or use keyset
   pagination with `(created_at, id) < (:last_created_at, :last_id)`; the
   ordering index already supports it.
3. **Volume:** declarative range partitioning of `analyses` by month makes
   retention a cheap `DROP PARTITION`.
4. **Read scaling:** point history and stats reads at a replica.
