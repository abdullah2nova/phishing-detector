#!/usr/bin/env bash
# Encrypted, verified logical backup of the PhishGuard database.
#
#   scripts/backup/backup.sh --out DIR --recipient-file PUBLIC_KEY.asc
#
# Connection: libpq environment only -- PGHOST, PGPORT, PGDATABASE, PGUSER (the
# schema owner, phishguard_owner), PGSSLMODE/PGSSLROOTCERT. The password comes
# from a password file (PGPASSFILE or ~/.pgpass, mode 0600), never from an
# argument, so it cannot end up in shell history, process lists or logs.
# PG_BIN may name the directory holding pg_dump and psql.
#
# What it writes to DIR (and nothing else, anywhere):
#   phishguard-<UTC time>.tar.gpg          tar(dump.pgc, manifest.json), encrypted to the recipient's public key
#   phishguard-<UTC time>.tar.gpg.sha256   checksum of the encrypted file
# The plaintext dump only ever exists in a private temporary directory that is
# deleted on exit. Only the holder of the matching PRIVATE key can restore;
# the machine running backups never needs it.
#
# Consistency: pg_dump reads everything in one snapshot (a single repeatable-
# read transaction), so the backup is consistent while the application runs.
# Left out on purpose: the identity key pads (phishguard_keys.identity_keys,
# equivalent to DB_IDENTITY_KEY -- re-install the key after a restore) and the
# disposable rate-limit counters. Owner and grant statements are kept.
# See docs/DISASTER_RECOVERY.md.
set -euo pipefail
umask 077

usage() { echo "usage: $0 --out DIR --recipient-file PUBLIC_KEY.asc" >&2; exit 2; }
out="" recipient=""
while [ $# -gt 0 ]; do
    case "$1" in
        --out) out="${2:-}"; shift 2 ;;
        --recipient-file) recipient="${2:-}"; shift 2 ;;
        *) usage ;;
    esac
done
[ -n "$out" ] && [ -n "$recipient" ] || usage
[ -f "$recipient" ] || { echo "recipient key file not found" >&2; exit 2; }
: "${PGDATABASE:?Set PGDATABASE (and PGHOST, PGPORT, PGUSER) in the environment}"
if [ -n "${PGPASSWORD:-}" ]; then
    echo "Refusing PGPASSWORD: put the password in a password file (PGPASSFILE, mode 0600) instead." >&2
    exit 2
fi

bin() { if [ -n "${PG_BIN:-}" ]; then printf '%s/%s' "$PG_BIN" "$1"; else printf '%s' "$1"; fi; }
PG_DUMP="$(bin pg_dump)" PSQL="$(bin psql)" PG_RESTORE="$(bin pg_restore)"
for tool in "$PG_DUMP" "$PSQL" "$PG_RESTORE" gpg tar sha256sum; do
    command -v "$tool" >/dev/null 2>&1 || { echo "missing tool: $tool" >&2; exit 2; }
done

# The owner sees every row only in the documented maintenance context (FORCE
# ROW LEVEL SECURITY); --enable-row-security makes pg_dump honour the policies
# instead of refusing to run.
export PGOPTIONS="-c phishguard.access=maintenance"
export PGAPPNAME="phishguard-backup"

work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
mkdir -p "$out"
stamp="$(date -u +%Y%m%dT%H%M%SZ)"
name="phishguard-$stamp.tar.gpg"

q() { "$PSQL" -XAtq -v ON_ERROR_STOP=1 -c "$1"; }
revision="$(q 'SELECT version_num FROM alembic_version')"
server_version="$(q 'SHOW server_version_num')"

echo "backup: dumping (one consistent snapshot)"
"$PG_DUMP" --format=custom --compress=6 --enable-row-security --no-password \
    --exclude-table-data=phishguard_keys.identity_keys \
    --exclude-table-data=phishguard_limits.counters \
    --file="$work/dump.pgc"
"$PG_RESTORE" --list "$work/dump.pgc" >/dev/null   # the archive is readable end to end

# Row counts from the same database, for the restore check (not the dump's
# snapshot: rows written meanwhile can make the restore show more, never fewer
# for append-only tables).
counts=""
for table in analyses url_findings detection_indicators users user_sessions account_tokens audit_events system_settings soc_incidents soc_incident_events; do
    exists="$(q "SELECT to_regclass('public.$table') IS NOT NULL")"
    [ "$exists" = t ] || continue
    counts="$counts\"$table\": $(q "SELECT count(*) FROM public.$table"), "
done
dump_sha="$(sha256sum "$work/dump.pgc" | cut -d' ' -f1)"
cat > "$work/manifest.json" <<EOF
{"format": 1, "created_at": "$stamp", "alembic_revision": "$revision", "server_version_num": $server_version,
 "dump_sha256": "$dump_sha", "excluded_data": ["phishguard_keys.identity_keys", "phishguard_limits.counters"],
 "row_counts_at_backup": {${counts%, }}}
EOF

echo "backup: encrypting to the recipient's public key"
tar -C "$work" -cf - dump.pgc manifest.json \
    | gpg --batch --no-tty --quiet --trust-model always --compress-algo none \
          --recipient-file "$recipient" --encrypt --output "$out/$name.partial"
mv "$out/$name.partial" "$out/$name"
(cd "$out" && sha256sum "$name" > "$name.sha256")

echo "backup: verifying"
(cd "$out" && sha256sum --quiet -c "$name.sha256")
# The file must be encrypted to exactly the recipient's (sub)key, and contain no plaintext.
expected="$(gpg --batch --with-colons --show-keys "$recipient" 2>/dev/null | awk -F: '$1=="sub"||$1=="pub"{print $5}')"
used="$( (gpg --batch --list-packets "$out/$name" 2>/dev/null || true) \
        | sed -n '/pubkey enc packet/{s/.*keyid \([0-9A-F]*\).*/\1/p;q;}')"
[ -n "$used" ] && printf '%s\n' "$expected" | grep -qx "$used" \
    || { echo "backup: encryption check failed" >&2; rm -f "$out/$name" "$out/$name.sha256"; exit 1; }
if grep -aq 'PGDMP' "$out/$name"; then
    echo "backup: plaintext dump header found in the output" >&2; rm -f "$out/$name" "$out/$name.sha256"; exit 1
fi

echo "backup: ok $out/$name (revision $revision, $(wc -c < "$out/$name" | tr -d ' ') bytes)"
