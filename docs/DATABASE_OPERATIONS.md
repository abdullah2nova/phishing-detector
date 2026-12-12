# Database Operations

Runbook for the PostgreSQL store: analysis history and the identity tables.
Architecture and schema: [DATABASE.md](DATABASE.md). First-time setup:
[DATABASE_SETUP.md](DATABASE_SETUP.md). Accounts, sessions, registration and
erasure of a person's data: [ACCOUNT_OPERATIONS.md](ACCOUNT_OPERATIONS.md).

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
| `flask --app wsgi auth cleanup [--older-than-days N] [--yes]` | delete long-dead sessions and one-time tokens (dry run by default) |
| `flask --app wsgi users …` | account administration; see [ACCOUNT_OPERATIONS.md](ACCOUNT_OPERATIONS.md) |

Migrations connect with `MIGRATION_DATABASE_URL` (owner role) when set,
otherwise `DATABASE_URL`. Plain `alembic upgrade head` works too. One run is
one transaction, however many revisions it applies. If any step fails, the
database stays at the revision it started from.

| Revision | Adds |
|---|---|
| `0001_analysis_history` | analyses, URL findings, detection indicators |
| `0002_identity_access` | users, sessions, one-time tokens, audit events, settings; `analyses.user_id` (existing rows stay `NULL`). Grants the runtime role (`DB_RUNTIME_ROLE`, default `phishguard_app`) its privileges on the new tables when that role exists |
| `0003_row_level_security` | Row-level security, enabled and forced, on analyses, URL findings and indicators; the `phishguard_rls` schema with the identity-check functions; takes `DELETE` on history and all writes on `alembic_version` from the runtime role. Changes no rows. See [ROW_LEVEL_SECURITY.md](ROW_LEVEL_SECURITY.md) |

## 0. A new database

The order for an empty production server. Each step was run end to end on a
throwaway PostgreSQL 17 cluster with `APP_ENV=production`, TLS-only
`pg_hba` rules and `sslmode=verify-full` (2026-12-12); CI repeats it in
Docker on every push (`.github/scripts/compose-smoke-test.sh`).

| Step | Command | Expected result |
|---|---|---|
| 1. Roles and database (administrative user) | `psql … -v owner_password=… -v app_password=… -v create_test_db=off -f docker/postgres/initdb/phishguard-bootstrap.psql` | roles `phishguard_owner`, `phishguard_app`; database `phishguard` only. Re-running changes nothing |
| 2. Check before migrating | `flask --app wsgi db status` | `schema: missing`, `transport: verified` |
| 3. Schema (owner) | `flask --app wsgi db upgrade` | 0001 → 0006 in one transaction; `Database schema is at head.` |
| 4. Identity key (owner) | `flask --app wsgi db identity-key install` | `Installed identity key '<id>'`. A second install with the same ID is refused |
| 5. Administrator (owner) | `flask --app wsgi users create-admin --email … [--password-stdin]` | `Created administrator …` |
| 6. Verify | `flask --app wsgi db status`; `GET /health/ready` | `schema: ok`, `row security: enforced`, `identity trust: enforced`; readiness 200 |

Steps 2–5 need `MIGRATION_DATABASE_URL` (owner) plus the same `SECRET_KEY`,
`DB_IDENTITY_KEY` and `DB_IDENTITY_KEY_ID` the API will use. Observed in the
walkthrough after step 6: plaintext TCP connections were refused by
`pg_hba`; the runtime role could not create a table (`permission denied for
schema public`) and saw 0 rows of `analyses` without a signed identity, while
the table held one row; signed in through the application, the same
administrator could analyze and read their history. See
[DEPLOYMENT.md § 3](DEPLOYMENT.md#3-first-deployment) for where each
credential goes.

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
3. Deploy the new app version. Readiness (`/health/ready`) is 503 with
   `"schema": "outdated"` whenever the applied revision differs from the
   code's, in either direction. Instances still running the old version
   therefore turn unready as soon as step 2 commits: plan a short maintenance
   window for releases that migrate (DEPLOYMENT.md § 4).
4. Still prefer expand/contract changes (add first, backfill, switch the
   code, remove in a later release), so that rolling back the application
   never requires rolling back the schema. Running old and new code side by
   side behind readiness is not supported yet.

**Rolling back:** roll back the application first. Downgrade the schema only
when the migration's downgrade is non-destructive. The downgrades are guarded:

- `flask db downgrade 0005_shared_rate_limits` puts back the 0005 body of
  `phishguard_limits.take()` (migration 0006 changes nothing else). Counters
  are kept, but the 0005 body lets concurrent callers that straddle a window
  boundary reset a counter and exceed a limit: downgrade only together with
  code that needs it.
- `flask db downgrade 0004_identity_trust` removes the shared rate-limit
  counters (migration 0005). Nothing of value is lost, but until you upgrade
  again the application cannot count limits in the database: set
  `RATE_LIMIT_BACKEND=memory` for the old code path or roll the code back too.
  It stops if someone added their own objects to `phishguard_limits`.
- `flask db downgrade 0003_row_level_security` removes identity trust
  (migration 0004): unsigned contexts count again and the runtime role gets
  back write access to accounts, sessions and tokens. It deletes no account
  data, but it drops the stored key pads, so it refuses while any identity
  key is installed, and it stops if someone added their own objects to
  `phishguard_auth` or `phishguard_keys` (IDENTITY_TRUST.md § 7).
- `flask db downgrade 0002_identity_access` removes row-level security and
  gives the runtime role back `DELETE` on history. It deletes no rows, and it
  stops if someone added their own objects to the `phishguard_rls` schema.
  Until you upgrade again, the database no longer enforces ownership.
- `flask db downgrade 0001_analysis_history` refuses while accounts, owned
  analyses or audit events exist.
- `flask db downgrade base` refuses while `analyses` holds rows.

Only after a verified backup, and only if the data should really be
discarded, re-run with `ALLOW_DESTRUCTIVE_DOWNGRADE=1`.

## 2. Backups and restore

**Use the scripts in `scripts/backup/`** (encrypted, checksummed, verified,
with a restore check into a separate database): see
[DISASTER_RECOVERY.md](DISASTER_RECOVERY.md). The notes below explain what
they do underneath and how to run `pg_dump` by hand.

Backups contain analyzed messages, so treat them as personal data:
- Encrypt them to a public key whose private half never sits with the
  backups. [ENCRYPTION.md § 7](ENCRYPTION.md#7-backup-encryption--operator-responsibility-procedure-verified)
  has the verified `pg_dump | gpg` pipeline and restore steps.
- Restrict access to them.
- Expire them on the same schedule as `HISTORY_RETENTION_DAYS`.

Never put them in the repository; `backups/` and `*.dump` are git-ignored.

```bash
# Logical backup (custom format: compressed, selective restore).
# Row-level security applies to the owner role too: back up in its maintenance context.
PGOPTIONS="-c phishguard.access=maintenance" \
pg_dump -h HOST -U phishguard_owner -d phishguard --enable-row-security -Fc -f backups/phishguard-$(date +%F).dump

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

**Backups after migration `0003`.** All of this was verified on a migrated
database, comparing a content fingerprint of every table:

| Command | Result |
|---|---|
| `pg_dump` as the owner, without `PGOPTIONS` | Fails: `query would be affected by row-level security policy`. Nothing is written silently |
| `pg_dump --enable-row-security` as the owner, **without** `PGOPTIONS` | **Dangerous.** Succeeds, but holds no analyses at all: the owner sees no rows outside its maintenance context |
| `pg_dump --enable-row-security` as the owner, with `PGOPTIONS="-c phishguard.access=maintenance"` (above) | Complete. The restore matched the live database table by table |
| `pg_dump` as a superuser (`docker compose exec postgres pg_dump -U postgres ...`) | Complete. Superusers bypass row-level security |
| `pg_restore` as the owner into a new database | Complete, policies included. The archive switches row-level security on after loading the rows, so no `PGOPTIONS` is needed |

A **data-only** restore into a database that already has the policies needs
the same `PGOPTIONS` as the backup. After any restore, compare the row counts
with the source, and run `flask db status`, which must show
`row security: enforced`.

**Backups after migration `0004`.** The owner's dump includes
`phishguard_keys.identity_keys`, whose HMAC pads are equivalent to
`DB_IDENTITY_KEY`: anyone with the backup could sign identities for the live
database. Leave the key data out and re-install the key after a restore:

```bash
PGOPTIONS="-c phishguard.access=maintenance" \
pg_dump -h HOST -U phishguard_owner -d phishguard --enable-row-security \
        --exclude-table-data=phishguard_keys.identity_keys -Fc -f backups/phishguard-$(date +%F).dump
# after pg_restore into the new database, as the owner, with the key in the environment:
flask --app wsgi db identity-key install
```

`flask db status` must then also show `identity trust: enforced`. If a backup
with the pads was ever exposed, rotate the key (IDENTITY_TRUST.md § 6).
A superuser dump (`pg_dump -U postgres ...`) includes the pads too: give it
the same `--exclude-table-data` flag.

Verified during development on a migrated scratch database: the dump above
held no key data (the same dump without the flag did); restored as the owner
into a new database, every other table matched the source; `flask db status`
showed `identity trust: key_not_installed` until `identity-key install`, then
`enforced`. The functions, their owner and the runtime role's privileges came
back unchanged.

For production, use the managed service's point-in-time recovery, or
continuous WAL archiving (pgBackRest or WAL-G). Keep `pg_dump` for portable
copies, and test a restore at least monthly.

**Docker volume** (superuser dump, key pads excluded):

```bash
docker compose exec -T postgres pg_dump -U postgres -Fc \
    --exclude-table-data=phishguard_keys.identity_keys phishguard > backups/phishguard.dump
# production-like stack: add  -f docker-compose.prod.yml --env-file .env.production  after "compose"
```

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
  retention period (never content), and so does a `history.purged` audit event.
- The purge connects as the owner role (`MIGRATION_DATABASE_URL`), in the
  owner-only maintenance context: since migration `0003` the runtime role
  cannot delete history. Without `MIGRATION_DATABASE_URL` it refuses to run.
- Schedule it with cron or a CI job if you adopt a fixed policy, and expire
  backups on the same schedule.

**Erasing one record** (e.g. a data-subject request), as the owner role:

```sql
BEGIN;
SET LOCAL phishguard.access = 'maintenance';        -- without it, row-level security hides the row: DELETE 0
DELETE FROM analyses WHERE id = '6f1c...'::uuid;   -- cascades to findings and indicators
COMMIT;
```

Then let backups age out, or re-take them.

**Erasing a person's account and analyses:** see
[ACCOUNT_OPERATIONS.md](ACCOUNT_OPERATIONS.md), section 8. Accounts cannot be
deleted while they own analyses (`RESTRICT`), so nothing disappears by
accident.

**Sessions and one-time tokens** are not personal history, but they pile up.
`flask auth cleanup` removes those that ended more than 30 days ago (dry run
without `--yes`). Audit events are kept until you delete them.

## 4. Monitoring

| Signal | Where |
|---|---|
| Liveness | `GET /health` → `{"status":"ok"}`; never touches the database |
| Readiness | `GET /health/ready` → 200 `ready` or 503 `not_ready` with `database: unavailable`, `schema: missing/outdated`, or (production) `row_security` / `identity_trust` not `enforced` |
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

- **Least privilege** is verified against a live server by the test suite.
  The runtime role, `phishguard_app`, never gets `TRUNCATE`, `DROP`, `ALTER`,
  `CREATE TABLE` or `CREATE EXTENSION`. On each table it gets only this:

  | Tables | Privileges | Why |
  |---|---|---|
  | `analyses`, `url_findings`, `detection_indicators` | `SELECT`, `INSERT` only, and row-level security limits both to the caller's rows | Analyses are immutable; the retention purge deletes as the owner |
  | `users` | `SELECT` on every column except `password_hash`; nothing else (since 0004) | Changes go through `phishguard_auth` |
  | `user_sessions` | `SELECT` only (since 0004) | Sign-in reads sessions; changes go through `phishguard_auth` |
  | `account_tokens` | `SELECT` only (since 0004) | Same; `auth cleanup` runs as the owner |
  | `audit_events` | `SELECT`, `INSERT` only | Append-only trail |
  | `system_settings` | `SELECT` only (since 0004) | Changes through `set_registration_open` |
  | `alembic_version` | `SELECT` only | Readiness reads the applied revision |
  | schema `phishguard_rls` | `USAGE`, and `EXECUTE` on its functions; nothing else | The policies' identity checks and organization-wide counts |
  | schema `phishguard_auth` | `USAGE`, `EXECUTE` on the 20 account functions (each demands a signed capability) | The only way to change identity data |
  | schema `phishguard_keys` | nothing | The identity key store |
  | schema `phishguard_limits` | `USAGE`, `EXECUTE` on `take` and `purge_expired`; nothing on the `counters` table (since 0005) | Can add hits; cannot read, lower or reset a counter |

  Tables added later start with `SELECT` only for the runtime role.

  Migrations `0002` to `0005` apply these grants for
  `DB_RUNTIME_ROLE`. If the role did not exist then, apply the grant
  statements from those files by hand, in order, once it does.
- **Row-level security and identity trust posture:** `flask db status` must
  show `row security: enforced` and `identity trust: enforced`. In
  production `/health/ready` fails otherwise. Never grant the runtime role
  `BYPASSRLS`, membership of the owner role, ownership of a table, write
  access to the identity tables, or `USAGE` on `phishguard_keys`.
- **Identity key:** `DB_IDENTITY_KEY` is a secret like the database
  passwords. Rotate it with `flask db identity-key install` (new ID), a
  deploy, and `flask db identity-key retire OLD_ID`
  ([IDENTITY_TRUST.md § 6](IDENTITY_TRUST.md#6-key-management)).
- **Optional hardening:**
  - On a dedicated server, revoke `CONNECT` on the `postgres` maintenance
    database from `PUBLIC`.
- **Rotating credentials** (also immediately after a suspected leak; see
  section 7). Generate every new value with
  `python -c "import secrets; print(secrets.token_urlsafe(32))"`.

  | Credential | Procedure | Effect on users |
  |---|---|---|
  | Runtime role password | `ALTER ROLE phishguard_app PASSWORD '…'` as an administrative user (`\password phishguard_app` in psql keeps it out of the history); update the API's secret; restart or roll the API | Open pooled connections keep working; new connections fail until the API has the new value, so restart promptly |
  | Owner role password | Same for `phishguard_owner`; update the operator job's secret | None (the API never uses it) |
  | `SECRET_KEY` | Replace the secret; restart the API | CSRF tokens issued before become invalid: open consoles get 403 on their next change until they reload. Sessions stay valid |
  | `DB_IDENTITY_KEY` | Install the new key under a **new** `DB_IDENTITY_KEY_ID`, deploy it, then `flask db identity-key retire OLD_ID` (IDENTITY_TRUST.md § 6) | None if done in this order |
  | `ANTHROPIC_API_KEY`, `SMTP_PASSWORD` | Create the new key at the provider, update the secret, restart, revoke the old key | None |
- **TLS:** production defaults to `sslmode=require` and refuses modes that
  allow plaintext. Prefer `verify-full` with the provider's CA bundle in the
  URL. Check the result with `flask db status` (`transport:` line); see
  [ENCRYPTION.md](ENCRYPTION.md).
- **No secrets in logs:** URLs are never logged, driver errors carry no bound
  parameters, and log fields are allow-listed.

## 7. Disaster recovery

Recovery point and time objectives are the owner's decision and depend on the
hosting plan (point-in-time recovery window, backup frequency). Write them
down before launch and test them with a real restore.

| Event | Response |
|---|---|
| Database lost or corrupted | Restore the latest verified backup (or a point in time) **into a new database** (section 2); run `flask db status`; if the key pads were excluded from the backup, `flask db identity-key install` with the current key; point `DATABASE_URL` / `MIGRATION_DATABASE_URL` at it; check readiness |
| Runtime password leaked | Rotate it (section 6). On its own it gives no access to analyses or accounts: row-level security and identity trust need a valid signature from `DB_IDENTITY_KEY`. Review `audit_events` and server logs for the exposure window |
| Owner password leaked | Rotate it at once. The owner can change the schema and read everything in its maintenance context: treat the data as exposed, review `pg_stat_activity` / server logs, and consider restoring from a backup taken before the exposure if tampering is suspected |
| `DB_IDENTITY_KEY` leaked (or a backup with key pads exposed) | Rotate the key with a new ID and retire the old one (IDENTITY_TRUST.md § 6). Combined with the runtime password, the old key allowed acting as any user |
| `SECRET_KEY` leaked | Rotate it (section 6). It only signs CSRF tokens; an attacker still needs a victim's session cookie |
| Identity key lost (not leaked) | Install a new key under a new ID and retire the lost one; no data is lost (the key signs live requests only) |
| Hosting region unavailable | Restore the latest off-site backup in another region, deploy the same image digests there, update DNS. Keep at least one encrypted backup outside the primary region |

Backups are only as good as the last restore test: restore into a scratch
database monthly and compare row counts (section 2).

## 8. Scaling: deferred work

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
