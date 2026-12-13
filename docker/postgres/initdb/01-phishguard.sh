#!/bin/sh
# Runs once, when the official postgres image initializes an empty volume.
# Passwords come from the container environment (see docker-compose.yml);
# nothing secret is stored in this repository. PHISHGUARD_CREATE_TEST_DB=off
# (docker-compose.prod.yml) skips the phishguard_test database.
set -eu

: "${PHISHGUARD_OWNER_PASSWORD:?PHISHGUARD_OWNER_PASSWORD must be set}"
: "${PHISHGUARD_APP_PASSWORD:?PHISHGUARD_APP_PASSWORD must be set}"

psql -v ON_ERROR_STOP=1 \
    --username "$POSTGRES_USER" \
    --dbname postgres \
    -v owner_password="$PHISHGUARD_OWNER_PASSWORD" \
    -v app_password="$PHISHGUARD_APP_PASSWORD" \
    -v create_test_db="${PHISHGUARD_CREATE_TEST_DB:-on}" \
    -f /docker-entrypoint-initdb.d/phishguard-bootstrap.psql
