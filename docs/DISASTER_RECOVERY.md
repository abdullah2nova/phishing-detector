# Backup and disaster recovery

What exists, what was rehearsed, and what an operator must still set up.
**No production backup exists yet**: there is no production database. The
scripts below are tested against disposable PostgreSQL 17 servers (locally
and in CI); they become production backups only once someone schedules them
against the production database and stores the output somewhere durable.

Related: [DATABASE_OPERATIONS.md § 2](DATABASE_OPERATIONS.md#2-backups-and-restore) (manual `pg_dump` notes) ·
[IDENTITY_TRUST.md](IDENTITY_TRUST.md) (identity key) · [ENCRYPTION.md](ENCRYPTION.md) ·
[OBSERVABILITY.md](OBSERVABILITY.md)

## 1. The scripts (`scripts/backup/`)

| Script | Does |
|---|---|
| `backup.sh --out DIR --recipient-file PUBLIC_KEY.asc` | One consistent `pg_dump` snapshot (custom format) as the schema owner in the maintenance context, encrypted with GnuPG to a **public** key, plus a SHA-256 file. Verifies the checksum, that the file is encrypted to that key, and that no plaintext dump header is present. The plaintext dump only exists in a private temporary directory, deleted on exit |
| `restore-verify.sh --backup FILE --target-db phishguard_restore_NAME [--keep] [--upgrade]` | Checks the SHA-256, decrypts (private key needed), checks the dump against the manifest checksum, restores into a **new** database in one transaction (refuses if it exists), then runs `verify_restore.py`. Drops the copy afterwards unless `--keep`. `--upgrade` applies this code's migrations to the copy |
| `verify_restore.py` | Post-restore validation: revision, row counts against the manifest, constraints validated, row-level security enabled and forced, key store and counters empty, security functions owned by the table owner and not executable by PUBLIC, runtime-role grants; with `DB_IDENTITY_KEY` set, installs the key and checks, as the runtime role, that row security and identity trust are `enforced` and an unsigned connection sees no analysis |
| `prune.sh --dir DIR --keep-days N [--keep-min M] [--apply]` | Retention by the UTC time in the file name; never deletes the `M` newest (default 7); dry run unless `--apply` |
| `rehearsal.sh` | The whole cycle on a disposable server, with throwaway keys (§ 4) |

**Credentials.** Every script takes the connection from the libpq environment
(`PGHOST`, `PGPORT`, `PGDATABASE`, `PGUSER`, `PGSSLMODE`, `PGSSLROOTCERT`) and the
password from a password file (`PGPASSFILE`, mode 0600). They refuse
`PGPASSWORD`, so a password never lands in shell history, a process listing or
a CI log. No script prints a connection string, key or row content.

**What a backup leaves out, on purpose:**

- `phishguard_keys.identity_keys` (data only): the HMAC pads are equivalent to
  `DB_IDENTITY_KEY`. Re-install the key after a restore
  (`flask --app wsgi db identity-key install`). A backup can therefore not be
  used to forge identities against the live database.
- `phishguard_limits.counters` (data only): disposable rate-limit counters.

Everything else is in it: schema, row-level security policies, functions,
owners and grants, analyses, accounts (with password hashes), sessions,
one-time token digests, audit events. **Backups are personal data**: encrypt
them (the script does), restrict who can read them, and apply the same
retention as the live data.

**Encryption keys.** Backups are encrypted to an OpenPGP public key. The
machine that runs backups holds only the public key; the private key is
needed only to restore.

- Generate the key pair offline (`gpg --quick-gen-key ... ed25519 cert`,
  `gpg --quick-add-key FPR cv25519 encr`), protect the private key with a
  passphrase, and store **two copies** in different places, neither of them
  next to the backups (e.g. a password manager vault and a sealed offline copy).
- Losing the private key makes every backup unreadable. Test that you can
  decrypt with the escrowed copy at every restore drill.
- Rotation: create a new key pair, switch `--recipient-file`; keep the old
  private key until the last backup encrypted to it has expired.

## 2. Targets (to be decided by the operator)

These are not measured production values; they follow from how the backups work.

| | With `backup.sh` only | With a managed PostgreSQL (PITR) |
|---|---|---|
| **RPO** (data you can lose) | Up to the interval between backups (24 h for a daily job), plus anything written while the last backup ran | Typically minutes (continuous WAL archiving), per the provider's documentation |
| **RTO** (time to serve again) | Provision PostgreSQL + restore + key install + checks + deploy. The restore step took **5.5 s for 15 analyses locally** (§ 4); it grows with data size and must be measured on a production-sized copy before promising anything | Provider restore time + key install + deploy |
| **Retention** | Recommended start: daily backups kept 14 days (`prune.sh --keep-days 14 --keep-min 7`) and one weekly copy kept 8 weeks in a separate location; align with the privacy policy, since analyses are personal data | Provider's PITR window, plus `backup.sh` exports for long-term copies if needed |

A logical dump is not continuous: it cannot restore to an arbitrary moment.
For a production service, use the managed provider's point-in-time recovery
**and** keep these encrypted logical backups as an independent copy that the
provider's own failure cannot destroy.

## 3. Procedures

**Daily backup** (example; schedule with cron, a systemd timer or the
platform's job runner, as the schema owner with read access to the database):

```bash
export PGHOST=db.internal PGPORT=5432 PGDATABASE=phishguard PGUSER=phishguard_owner \
       PGSSLMODE=verify-full PGSSLROOTCERT=/etc/phishguard/ca.crt PGPASSFILE=/etc/phishguard/backup.pgpass
scripts/backup/backup.sh --out /var/backups/phishguard --recipient-file /etc/phishguard/backup-public.asc
scripts/backup/prune.sh --dir /var/backups/phishguard --keep-days 14 --keep-min 7 --apply
# then copy the new .tar.gpg and .sha256 to separate, access-controlled storage
```

Alert when the newest backup is older than 26 hours or the job fails.

**Before every release** ([RELEASE_CHECKLIST.md](RELEASE_CHECKLIST.md)):
take a backup with `backup.sh`, check it with `restore-verify.sh` on the
drill server, and keep it until the release is confirmed. It is the
rollback point if a migration has to be undone by restore rather than by
downgrade. (`1.0.0-rc.1` adds migration `0006`, which only replaces a
function body and downgrades cleanly; DATABASE_OPERATIONS.md.)

**Monthly restore drill** (on a separate, non-production server):

```bash
export PGHOST=restore-test.internal PGUSER=postgres PGDATABASE=postgres PGPASSFILE=~/.restore.pgpass
DB_IDENTITY_KEY=... scripts/backup/restore-verify.sh \
    --backup phishguard-YYYYMMDDTHHMMSSZ.tar.gpg --target-db phishguard_restore_drill
```

Record how long it took: that is your measured RTO for the restore step.

**Disaster recovery** (database lost or corrupted):

1. Stop the API (or put it in maintenance) so nothing writes to a broken database.
2. Provision a new PostgreSQL 17 server; run the bootstrap
   (`docker/postgres/initdb/phishguard-bootstrap.psql`) to create the roles.
3. Restore the newest good backup into the `phishguard` database
   (`restore-verify.sh --keep` into `phishguard_restore_...`, then point the
   application at it, or `pg_restore --single-transaction` straight into a new
   `phishguard` database after the check passed on a copy).
4. Install the identity key: `flask --app wsgi db identity-key install`
   (owner credentials, `DB_IDENTITY_KEY` from the secret store).
5. `flask --app wsgi db upgrade` if the code is newer than the backup, then
   `flask --app wsgi db status`: schema `ok`, row security `enforced`,
   identity trust `enforced`.
6. Start the API; `/health/ready` must be 200. Tell users that analyses and
   account changes after the backup's time are lost (RPO).
7. If the old database or a backup may have been exposed, rotate the runtime
   and owner passwords, `SECRET_KEY` and `DB_IDENTITY_KEY` (IDENTITY_TRUST.md § 6).

**Lost secrets**

| Lost | Effect | Recovery |
|---|---|---|
| Backup private key | Backups unreadable | Escrowed copy (§ 1). Without one, the backups are gone: start a new key pair and a new backup series immediately |
| `DB_IDENTITY_KEY` | Signed-in requests fail closed (readiness `identity_trust` not enforced) | Generate a new key, `identity-key install`, deploy it, `identity-key retire` the old ID. No data is lost |
| `SECRET_KEY` | CSRF tokens and rate-limit bucket names change | Set a new one and redeploy: users reload the console; counters restart |
| Database passwords | Application cannot connect | `ALTER ROLE ... PASSWORD` as the superuser, update the secret store |
| `METRICS_TOKEN` | Scrapes answer 401; nothing else changes | Set a new token in the secret store and in the scraper, redeploy |

## 4. Rehearsal results

`scripts/backup/rehearsal.sh` runs the full cycle on a disposable server with
an OpenPGP key and an identity key generated for that run only:

1. source database at revision `0004_identity_trust`, seeded **through the
   real API** (3 accounts, 9 analyses, sessions, audit events), identity key installed;
2. backup A, restore into a new database, migrate the copy to head, validate;
3. source migrated to head, 2 more accounts and 6 analyses, shared rate-limit
   counters in use; backup B, restore, validate, then compare **every table**
   (row count and MD5 of all rows) between source and copy;
4. a backup with one corrupted byte and a restore without the private key
   must both be refused;
5. retention with `--keep-days 0 --keep-min 1` must keep only the newest
   backup (and delete the older one's checksum file too).

**Local run, 2026-12-12** (Windows laptop, portable PostgreSQL 17 binaries,
GnuPG 2.4.8, Python 3.14): passed. Every check in `verify_restore.py` passed
for both backups (32 security functions; row security `enforced` and identity
trust `enforced` as the runtime role; 0 of 15 analyses visible to an unsigned
connection); all 9 compared tables identical; both refusals and retention as
expected. Durations for this tiny dataset (wall clock, including process
start-up): backup A 5.5 s (123 054 bytes encrypted), restore A with migration
and checks 7.8 s, backup B 5.3 s (133 296 bytes), restore B with checks 5.5 s.
They say nothing about large databases.

**CI** runs the same rehearsal on every push (backend job, against that run's
PostgreSQL 17 container); the durations appear as notices in the job.

## 5. Limits

- Local and CI rehearsals use small synthetic datasets on the same machine.
  They prove correctness of the procedure, not production RTO.
- No backup is uploaded anywhere by these scripts; choosing and securing
  off-site storage is the operator's decision (it was deliberately not done here).
- A logical dump taken while the application writes is consistent (one
  snapshot) but the manifest's row counts are read separately; on a busy
  database append-only tables can show more rows than the dump holds. The
  check then fails safe (the operator re-checks the counts by hand).
- Managed-database features (PITR, cross-region replicas) are not available
  locally and have not been tested.
