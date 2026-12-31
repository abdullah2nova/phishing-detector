#!/bin/sh
# Only against the disposable production-like stack in CI.
set -eu
[ "${CI:-}" = true ] && [ "${GITHUB_ACTIONS:-}" = true ] || {
    echo "This smoke test is restricted to GitHub Actions." >&2; exit 1;
}
umask 077
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
dc() { docker compose --env-file .env.production "$@"; }
ops() { dc --profile ops run --rm -T migrate flask --app wsgi "$@"; }
cp "$1" "$work/admin"
for spec in owner:user analyst:analyst outsider:user; do
    name="${spec%:*}"
    role="${spec#*:}"
    secret="$(python3 -c 'import secrets; print(secrets.token_urlsafe(24))')"
    printf '::add-mask::%s\n' "$secret"
    printf '%s\n' "$secret" > "$work/$name"
    unset secret
    ops users create-admin --email "soc-$name@example.test" --password-stdin < "$work/$name"
    ops users set-role "soc-$name@example.test" "$role"
done
export ENABLE_SOC_INCIDENTS=true
dc up -d --wait --no-deps --force-recreate api web
node .github/scripts/soc-browser-smoke.mjs "http://localhost:${WEB_PORT:-8080}" "$work"
# Leave the remainder of the CI run in its normal feature-off configuration.
unset ENABLE_SOC_INCIDENTS
dc up -d --wait --no-deps --force-recreate api web
curl --silent --show-error --fail "http://localhost:${WEB_PORT:-8080}/api/auth/session" |
    jq -e '.soc_enabled != true' >/dev/null
