#!/bin/sh
# Smoke test for docker-compose.prod.yml (run by .github/workflows/ci.yml after
# the images are built, with COMPOSE_FILE=docker-compose.prod.yml and a
# throwaway .env.production). Usage: compose-smoke-test.sh ADMIN_PASSWORD_FILE
#
# Brings the stack up the documented way (database, migrations, identity
# key, services, administrator) and checks the production controls from the
# outside. Never prints a secret.
set -eu

admin_password_file="$1"
port="${WEB_PORT:-8080}"
base="http://localhost:$port"
work="$(mktemp -d)"

dc() { docker compose --env-file .env.production "$@"; }
ops() { dc --profile ops run --rm -T migrate flask --app wsgi "$@"; }
# localhost (not 127.0.0.1): curl keeps Secure cookies only for HTTPS or localhost.
http() { curl --silent --show-error --resolve "localhost:$port:127.0.0.1" "$@"; }
# status_of OUTPUT_FILE CURL_ARGS...: prints the HTTP status, writes the body to OUTPUT_FILE.
status_of() { out="$1"; shift; http -o "$out" -w '%{http_code}' "$@"; }
step() { current_step="$*"; printf '\n== %s\n' "$*"; }
fail() { echo "FAIL: $*" >&2; echo "::error title=smoke test::$*" | tr -d '\r'; exit 1; }
# Any other failing command: name the step it happened in.
current_step="start"
on_exit() { code=$?; rm -rf "$work"; [ "$code" -eq 0 ] || echo "::error title=smoke test::exit $code during: $current_step"; }
trap on_exit EXIT
expect() { [ "$2" = "$3" ] || fail "$1: expected $3, got $2"; echo "ok: $1 ($2)"; }

step "PostgreSQL (TLS-only TCP, no published port)"
dc up -d --wait postgres
if out="$(dc exec -T postgres psql "host=127.0.0.1 dbname=postgres user=postgres sslmode=disable" -Atc 'select 1' 2>&1)"; then
    fail "a plaintext TCP connection was accepted"
fi
echo "$out" | grep -q 'no encryption' || fail "unexpected refusal: $out"
echo "ok: plaintext TCP refused by pg_hba.prod.conf"
if dc port postgres 5432 >/dev/null 2>&1; then fail "PostgreSQL port is published"; fi
echo "ok: PostgreSQL port not published"
expect "phishguard_test database absent" \
    "$(dc exec -T postgres psql -U postgres -d postgres -Atc "select count(*) from pg_database where datname = 'phishguard_test'")" 0

step "Migrations and identity key (owner credentials, one-off container)"
ops db upgrade
ops db identity-key install
ops db identity-key status

step "API and console"
dc up -d --wait
ops users create-admin --email admin@example.test --password-stdin < "$admin_password_file"
dc exec -T api gunicorn --check-config wsgi:app
echo "ok: gunicorn --check-config"
dc exec -T api flask --app wsgi db status

step "Containers run unprivileged on read-only filesystems"
expect "api uid" "$(dc exec -T api id -u | tr -d '\r')" 10001
[ "$(dc exec -T web id -u | tr -d '\r')" != 0 ] || fail "web runs as root"
echo "ok: web is not root"
if dc exec -T api sh -c 'touch /app/probe' 2>/dev/null; then fail "api root filesystem is writable"; fi
echo "ok: api filesystem read-only"

step "Health"
expect "/healthz" "$(status_of /dev/null "$base/healthz")" 200
ready="$(http "$base/health/ready")"
echo "$ready"
echo "$ready" | jq -e '.status == "ready" and .checks.schema == "ok"
    and .checks.row_security == "enforced" and .checks.identity_trust == "enforced"' >/dev/null \
    || fail "readiness"

step "Console: SPA routing and security headers"
http -D "$work/headers" -o "$work/page.html" "$base/history"
head -n 1 "$work/headers" | grep -q ' 200' || fail "SPA route did not return 200"
grep -q '<div id="root">' "$work/page.html" || fail "SPA route did not serve index.html"
for header in "content-security-policy: default-src 'self'" "x-frame-options: DENY" \
              "x-content-type-options: nosniff" "referrer-policy: no-referrer"; do
    grep -qi "^$header" "$work/headers" || fail "missing header: $header"
done
if grep -qi '^server: nginx/' "$work/headers"; then fail "nginx version disclosed"; fi
echo "ok: console headers"

step "API through the proxy: authentication, CSRF, history"
json='Content-Type: application/json'
expect "anonymous analyze" "$(status_of /dev/null -H "$json" -H "Origin: $base" --data-binary '{"message":"hello"}' "$base/api/analyze")" 401
(umask 077; jq -n --rawfile p "$admin_password_file" '{email: "admin@example.test", password: ($p | rtrimstr("\n"))}' > "$work/login.json")
expect "cross-origin sign-in" \
    "$(status_of /dev/null -H "$json" -H "Origin: https://evil.example" --data-binary @"$work/login.json" "$base/api/auth/login")" 403
expect "sign-in" "$(status_of "$work/session.json" -c "$work/jar" -H "$json" -H "Origin: $base" \
    --data-binary @"$work/login.json" "$base/api/auth/login")" 200
grep -q '__Host-' "$work/jar" || fail "session cookie is not __Host- prefixed"
http -b "$work/jar" "$base/api/auth/session" | jq -e '.soc_enabled != true' >/dev/null || fail "SOC must default to off"
echo "ok: SOC defaults to off"
csrf="$(jq -r '.csrf_token' "$work/session.json")"
[ -n "$csrf" ] && [ "$csrf" != null ] || fail "no CSRF token"
message='{"message":"URGENT: verify your account now at http://paypa1-login.tk/secure"}'
expect "analyze without CSRF token" "$(status_of /dev/null -b "$work/jar" -H "$json" -H "Origin: $base" \
    --data-binary "$message" "$base/api/analyze")" 403
expect "analyze" "$(status_of /dev/null -b "$work/jar" -H "$json" -H "Origin: $base" -H "X-CSRF-Token: $csrf" \
    --data-binary "$message" "$base/api/analyze")" 200
http -b "$work/jar" "$base/api/history" | jq -e '.total >= 1' >/dev/null || fail "analysis not in history"
echo "ok: history holds the analysis"

step "Shared rate limits (migration 0005)"
dc logs api 2>&1 | grep -q '"rate_limit_backend_selected", "reason": "database failure_mode=closed"' \
    || fail "the API is not using the shared database limiter in fail-closed mode"
counters="$(dc exec -T postgres psql -U postgres -d phishguard -Atc 'select count(*) from phishguard_limits.counters' | tr -d '\r')"
[ "$counters" -ge 2 ] || fail "expected shared counters for the analysis (IP and account), found $counters"
echo "ok: $counters shared counters, database backend, fail closed"

step "Metrics: private to the API, token required, summed over workers"
expect "/metrics through the proxy is not the exporter" "$(status_of "$work/proxied-metrics" "$base/metrics")" 200
if grep -q 'phishguard_' "$work/proxied-metrics"; then fail "nginx exposes the metrics"; fi
echo "ok: nginx serves the console for /metrics, not the exporter"
scrape() {
    dc exec -T api python -c 'import os, sys, urllib.request as u
auth = {"Authorization": "Bearer " + os.environ["METRICS_TOKEN"]} if sys.argv[1] == "token" else {}
try:
    print(u.urlopen(u.Request("http://127.0.0.1:8000/metrics", headers=auth), timeout=5).read().decode())
except u.HTTPError as e:
    print("HTTP", e.code)' "$1"
}
expect "metrics without the token" "$(scrape none | tr -d '\r')" "HTTP 401"
scrape token > "$work/metrics.txt"
# has_series NAME LABEL...: a sample of NAME carrying every given label (in any order).
has_series() {
    name="$1"; shift
    lines="$(grep "^$name{" "$work/metrics.txt")" || return 1
    for label in "$@"; do lines="$(printf '%s\n' "$lines" | grep -F "$label")" || return 1; done
}
has_series phishguard_http_requests_total 'endpoint="analyze.analyze_message_route"' 'status_class="2xx"' \
    || fail "analysis requests missing from the metrics"
has_series phishguard_rate_limit_decisions_total 'scope="analysis"' 'outcome="allowed"' \
    || fail "rate-limit decisions missing from the metrics"
version="$(tr -d '\r\n' < VERSION)"
has_series phishguard_build_info "version=\"$version\"" || fail "the API does not report release $version"
echo "ok: $(grep -c '^phishguard_' "$work/metrics.txt") phishguard series; release $version"

step "Proxy rate limit (analysis zone)"
limited=0
i=0
while [ "$i" -lt 25 ]; do
    code="$(status_of "$work/limit.html" -H "$json" -H "Origin: $base" \
        --data-binary '{"url":"http://example.com"}' "$base/api/url-check")"
    if [ "$code" = 429 ] && grep -q 'nginx' "$work/limit.html"; then limited=$((limited + 1)); fi
    i=$((i + 1))
done
[ "$limited" -gt 0 ] || fail "nginx never rate-limited 25 rapid analysis requests"
echo "ok: nginx answered 429 to $limited of 25 rapid requests"

step "Graceful shutdown"
dc stop api
expect "api exit code after SIGTERM" "$(docker inspect -f '{{.State.ExitCode}}' "$(dc ps -a -q api)")" 0

echo
echo "Smoke test passed."
