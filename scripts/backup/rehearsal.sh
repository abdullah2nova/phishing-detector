#!/usr/bin/env bash
# End-to-end backup and restore rehearsal on a DISPOSABLE PostgreSQL server.
#
#   REHEARSAL_DISPOSABLE_SERVER=yes scripts/backup/rehearsal.sh
#
# Never point this at a server holding real data: it creates and drops the
# databases phishguard_rehearsal_src and phishguard_restore_rehearsal_*.
# Connection: libpq environment for a superuser of that server (PGHOST,
# PGPORT, PGUSER, PGDATABASE=postgres) and a password file (PGPASSFILE) with
# entries for it, phishguard_owner and phishguard_app (roles created by
# docker/postgres/initdb/phishguard-bootstrap.psql). PG_BIN and PYTHON as for
# the other scripts. Run from the repository root.
#
# What it proves, with throwaway keys generated for this run only:
#  1. an old-revision backup (0004) restores and migrates to this code's head;
#  2. a head backup restores row-for-row identical (every table compared by
#     checksum), with row security, grants and identity trust working after
#     the key is re-installed;
#  3. a corrupted file and a missing private key are both refused;
#  4. retention keeps the newest backup and deletes older ones.
set -euo pipefail
umask 077
[ "${REHEARSAL_DISPOSABLE_SERVER:-}" = yes ] || {
    echo "Set REHEARSAL_DISPOSABLE_SERVER=yes to confirm the server holds no real data." >&2; exit 2; }
[ -n "${PGPASSFILE:-}" ] || { echo "Set PGPASSFILE (passwords for the superuser, owner and runtime roles)." >&2; exit 2; }

here="$(cd "$(dirname "$0")" && pwd)"
bin() { if [ -n "${PG_BIN:-}" ]; then printf '%s/%s' "$PG_BIN" "$1"; else printf '%s' "$1"; fi; }
PSQL="$(bin psql)"
PYTHON="${PYTHON:-python3}"
SRC=phishguard_rehearsal_src
admin() { "$PSQL" -XAtq -v ON_ERROR_STOP=1 "$@"; }
as_owner() { PGUSER=phishguard_owner PGDATABASE=$SRC PGOPTIONS="-c phishguard.access=maintenance" "$@"; }
now() { date +%s.%N; }
elapsed() { awk -v a="$1" -v b="$(now)" 'BEGIN { printf "%.1f", b - a }'; }

work="$(mktemp -d)"
export GNUPGHOME="$work/gnupg"
mkdir -m 700 "$GNUPGHOME"
cleanup() {
    admin -c "DROP DATABASE IF EXISTS $SRC" >/dev/null 2>&1 || true
    for db in $(admin -c "SELECT datname FROM pg_database WHERE datname LIKE 'phishguard\_restore\_rehearsal%'" 2>/dev/null); do
        admin -c "DROP DATABASE IF EXISTS \"$db\"" >/dev/null 2>&1 || true
    done
    gpgconf --kill all >/dev/null 2>&1 || true
    rm -rf "$work"
}
trap cleanup EXIT
step() { printf '\n== %s\n' "$*"; }
fail() { echo "REHEARSAL FAILED: $*" >&2; exit 1; }

step "Throwaway keys for this run (never stored outside $work)"
gpg --batch --quiet --passphrase '' --quick-gen-key "PhishGuard rehearsal <rehearsal@example.invalid>" ed25519 cert 1d
fpr="$(gpg --batch --with-colons --list-keys | awk -F: '$1=="fpr"{print $10; exit}')"
gpg --batch --quiet --passphrase '' --quick-add-key "$fpr" cv25519 encr 1d
gpg --batch --armor --export "$fpr" > "$work/recipient.asc"
export DB_IDENTITY_KEY DB_IDENTITY_KEY_ID=rehearsal
DB_IDENTITY_KEY="$("$PYTHON" -c 'import secrets; print(secrets.token_urlsafe(32))')"

step "Source database at revision 0004 with sample data"
admin -c "DROP DATABASE IF EXISTS $SRC" >/dev/null
admin -c "CREATE DATABASE $SRC OWNER phishguard_owner" >/dev/null
migrate() {
    as_owner "$PYTHON" -c 'import os, sys
sys.path.insert(0, os.getcwd())
from alembic import command
from sqlalchemy import create_engine
from sqlalchemy.pool import NullPool
from app.db.schema import alembic_config
engine = create_engine("postgresql+psycopg://", connect_args={"dbname": os.environ["PGDATABASE"]}, poolclass=NullPool)
with engine.begin() as connection:
    command.upgrade(alembic_config(connection=connection), sys.argv[1])
    if sys.argv[2] == "install-key":
        from app.db import identity_keys
        from app.db.assertions import IdentitySigner, parse_key
        identity_keys.install(connection, IdentitySigner(os.environ["DB_IDENTITY_KEY_ID"], parse_key(os.environ["DB_IDENTITY_KEY"])))
engine.dispose()' "$1" "${2:-}"
}
migrate 0004_identity_trust install-key
REHEARSAL_DB=$SRC "$PYTHON" "$here/seed_sample.py" --users 3 --prefix old

step "Backup A (revision 0004)"
mkdir -p "$work/backups"
started="$(now)"
as_owner bash "$here/backup.sh" --out "$work/backups" --recipient-file "$work/recipient.asc"
echo "backup A took $(elapsed "$started") s"
sleep 1   # backups are named by the second
backup_a="$(ls "$work/backups"/phishguard-*.tar.gpg | head -n 1)"

step "Restore A into a new database and migrate it to this code's head"
started="$(now)"
bash "$here/restore-verify.sh" --backup "$backup_a" --target-db phishguard_restore_rehearsal_a --upgrade
echo "restore A (incl. migration and checks) took $(elapsed "$started") s"

step "Source migrated to head, more sample data, shared rate-limit counters in use"
migrate head
REHEARSAL_DB=$SRC "$PYTHON" "$here/seed_sample.py" --users 2 --prefix new --limits --soc

step "Backup B (head)"
started="$(now)"
as_owner bash "$here/backup.sh" --out "$work/backups" --recipient-file "$work/recipient.asc"
echo "backup B took $(elapsed "$started") s"
backup_b="$(ls "$work/backups"/phishguard-*.tar.gpg | sort | tail -n 1)"
[ "$backup_b" != "$backup_a" ] || fail "backup B was not written"

step "Restore B and compare every table with the source"
started="$(now)"
bash "$here/restore-verify.sh" --backup "$backup_b" --target-db phishguard_restore_rehearsal_b --keep
echo "restore B (incl. checks) took $(elapsed "$started") s"
tables="analyses url_findings detection_indicators users user_sessions account_tokens audit_events system_settings soc_incidents soc_incident_events alembic_version"
for table in $tables; do
    sql="SELECT count(*) || ':' || md5(coalesce(string_agg(t::text, '|' ORDER BY t::text), '')) FROM public.$table t"
    source="$(PGDATABASE=$SRC admin -c "$sql")"
    restored="$(PGDATABASE=phishguard_restore_rehearsal_b admin -c "$sql")"
    [ "$source" = "$restored" ] || fail "$table differs after restore"
    echo "ok   $table identical (${source%%:*} rows)"
done
[ "$(PGDATABASE=$SRC admin -c 'SELECT count(*) FROM analyses')" -ge 15 ] || fail "too little sample data"
[ "$(PGDATABASE=$SRC admin -c 'SELECT count(*) FROM soc_incidents')" -eq 2 ] || fail "missing SOC rehearsal cases"
[ "$(PGDATABASE=$SRC admin -c 'SELECT count(*) FROM soc_incident_events')" -eq 2 ] || fail "missing SOC rehearsal events"
[ "$(PGDATABASE=$SRC admin -c 'SELECT count(*) FROM phishguard_limits.counters')" -gt 0 ] || fail "no counters in the source"
echo "ok   source had live rate-limit counters; the restore starts with none (checked above)"

step "Refusals: corrupted file, missing private key"
cp "$backup_b" "$work/corrupt.tar.gpg"
cp "$backup_b.sha256" "$work/corrupt.tar.gpg.sha256"
sed -i "s#$(basename "$backup_b")#corrupt.tar.gpg#" "$work/corrupt.tar.gpg.sha256"
printf 'X' | dd of="$work/corrupt.tar.gpg" bs=1 seek=4096 conv=notrunc 2>/dev/null
if bash "$here/restore-verify.sh" --backup "$work/corrupt.tar.gpg" --target-db phishguard_restore_rehearsal_c 2>/dev/null; then
    fail "a corrupted backup was accepted"
fi
echo "ok   corrupted backup refused"
if GNUPGHOME="$work/empty-gnupg" bash -c 'mkdir -m 700 "$GNUPGHOME" && "$0" "$@"' \
        bash "$here/restore-verify.sh" --backup "$backup_b" --target-db phishguard_restore_rehearsal_d 2>/dev/null; then
    fail "a backup was restored without the private key"
fi
echo "ok   restore without the private key refused"

step "Retention: keep the newest, delete the rest"
bash "$here/prune.sh" --dir "$work/backups" --keep-days 0 --keep-min 1 --apply
[ "$(ls "$work/backups"/phishguard-*.tar.gpg | wc -l)" -eq 1 ] || fail "retention kept the wrong number of backups"
[ -f "$backup_b" ] && [ ! -f "$backup_a" ] && [ ! -f "$backup_a.sha256" ] || fail "retention deleted the wrong backup"
echo "ok   newest kept, older deleted with its checksum"

echo
echo "Rehearsal passed."
