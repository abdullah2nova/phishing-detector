#!/usr/bin/env bash
# Restore a backup into a NEW, separate database and prove it is usable.
#
#   scripts/backup/restore-verify.sh --backup FILE.tar.gpg --target-db phishguard_restore_<name> [--keep] [--upgrade]
#
# Connection: libpq environment for an administrative role on the RESTORE
# server (allowed to CREATE DATABASE; PGDATABASE = a maintenance database such
# as postgres). Passwords from a password file only (PGPASSFILE / ~/.pgpass).
# The roles phishguard_owner and phishguard_app must exist there
# (docker/postgres/initdb/phishguard-bootstrap.psql).
# Decryption needs the private key in the gpg keyring (GNUPGHOME).
# PG_BIN: directory of pg_restore/psql/createdb. PYTHON: the project's
# interpreter (default python3), run from the repository root.
#
# Optional, for the identity-trust and row-security checks as the runtime
# role: RESTORE_RUNTIME_USER (default phishguard_app, password in the password
# file) and DB_IDENTITY_KEY / DB_IDENTITY_KEY_ID -- the key is installed in the
# restored database, exactly as after a real restore.
#
# Never touches an existing database: the target must not exist and its name
# must start with phishguard_restore_. It is dropped after a successful check
# unless --keep. --upgrade also applies this code's migrations to the restored
# copy (migration compatibility of an older backup).
set -euo pipefail
umask 077

usage() { echo "usage: $0 --backup FILE.tar.gpg --target-db phishguard_restore_NAME [--keep] [--upgrade]" >&2; exit 2; }
backup="" target="" keep=0 upgrade=""
while [ $# -gt 0 ]; do
    case "$1" in
        --backup) backup="${2:-}"; shift 2 ;;
        --target-db) target="${2:-}"; shift 2 ;;
        --keep) keep=1; shift ;;
        --upgrade) upgrade="--upgrade"; shift ;;
        *) usage ;;
    esac
done
[ -f "$backup" ] || usage
[[ "$target" =~ ^phishguard_restore_[a-z0-9_]{1,40}$ ]] || { echo "target must match phishguard_restore_[a-z0-9_]+" >&2; exit 2; }
if [ -n "${PGPASSWORD:-}" ]; then
    echo "Refusing PGPASSWORD: use a password file (PGPASSFILE, mode 0600)." >&2; exit 2
fi
bin() { if [ -n "${PG_BIN:-}" ]; then printf '%s/%s' "$PG_BIN" "$1"; else printf '%s' "$1"; fi; }
PSQL="$(bin psql)" PG_RESTORE="$(bin pg_restore)"
PYTHON="${PYTHON:-python3}"
here="$(cd "$(dirname "$0")" && pwd)"

exists="$("$PSQL" -XAtq -v ON_ERROR_STOP=1 -c "SELECT count(*) FROM pg_database WHERE datname = '$target'")"
[ "$exists" = 0 ] || { echo "restore: database $target already exists; refusing to touch it" >&2; exit 1; }

echo "restore: checking integrity"
[ -f "$backup.sha256" ] || { echo "restore: checksum file $backup.sha256 missing" >&2; exit 1; }
(cd "$(dirname "$backup")" && sha256sum --quiet -c "$(basename "$backup").sha256")

work="$(mktemp -d)"
created=0
cleanup() {
    rm -rf "$work"
    if [ "$created" -eq 1 ] && [ "$keep" -eq 0 ]; then
        "$PSQL" -XAtq -c "DROP DATABASE IF EXISTS \"$target\"" >/dev/null 2>&1 || true
    fi
}
trap cleanup EXIT

echo "restore: decrypting (private key required)"
gpg --batch --no-tty --quiet --decrypt "$backup" | tar -C "$work" -xf - dump.pgc manifest.json
[ "$(sha256sum "$work/dump.pgc" | cut -d' ' -f1)" = "$("$PYTHON" -c 'import json,sys; print(json.load(open(sys.argv[1]))["dump_sha256"])' "$work/manifest.json")" ] \
    || { echo "restore: dump checksum does not match the manifest" >&2; exit 1; }
"$PG_RESTORE" --list "$work/dump.pgc" >/dev/null

echo "restore: creating $target and restoring in one transaction"
"$PSQL" -XAtq -v ON_ERROR_STOP=1 -c "CREATE DATABASE \"$target\" OWNER phishguard_owner" >/dev/null
created=1
"$PG_RESTORE" --exit-on-error --single-transaction --no-password --dbname="$target" "$work/dump.pgc"

echo "restore: validating"
RESTORE_TARGET_DB="$target" "$PYTHON" "$here/verify_restore.py" --manifest "$work/manifest.json" $upgrade

if [ "$keep" -eq 1 ]; then
    echo "restore: ok, kept $target for inspection (drop it when done)"
else
    echo "restore: ok, dropping $target"
fi
