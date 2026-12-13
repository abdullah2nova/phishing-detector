#!/bin/sh
# Throwaway TLS certificates and .env.production for one CI run of the
# production-like stack (ci.yml and benchmark.yml). Every value is random,
# generated on the runner, masked in the log and gone with the runner: no
# repository secret, no production credential.
#
#   sh .github/scripts/throwaway-settings.sh ADMIN_PASSWORD_FILE
set -eu

admin_password_file="$1"
sh docker/tls/generate-local-certs.sh
umask 077
gen() { python3 -c "import secrets; print(secrets.token_urlsafe($1))"; }
for spec in POSTGRES_PASSWORD:32 PHISHGUARD_OWNER_PASSWORD:32 PHISHGUARD_APP_PASSWORD:32 \
            SECRET_KEY:48 DB_IDENTITY_KEY:32 METRICS_TOKEN:32; do
    value="$(gen "${spec#*:}")"
    echo "::add-mask::$value"
    printf '%s=%s\n' "${spec%%:*}" "$value" >> .env.production
done
echo "DB_IDENTITY_KEY_ID=ci1" >> .env.production
admin_password="$(gen 24)"
echo "::add-mask::$admin_password"
printf '%s\n' "$admin_password" > "$admin_password_file"
