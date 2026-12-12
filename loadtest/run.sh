#!/bin/sh
# Run one load-test profile against the LOCAL production-like stack and check
# its invariants. Never point this at a shared or public system.
#
#   sh loadtest/run.sh PROFILE [FAULT]
#
#   PROFILE  smoke | normal | ramp | spike | sustained | saturation | fault
#            (stages in loadtest/locustfile.py; "fault" is 100 s of steady
#            load for the fault scenarios)
#   FAULT    none (default)
#            db-latency    add DB_LATENCY_MS (default 20) to every packet
#                          PostgreSQL sends, for the whole run (tc netem)
#            db-partition  drop every packet to PostgreSQL for FAULT_SECONDS
#                          (default 30) from FAULT_AT (default 20) s: a vanished
#                          host; the shared limiter fails closed (iptables)
#            db-pause      freeze the PostgreSQL container for the same window:
#                          connections stay open but nothing answers
#            db-stop       stop PostgreSQL for the same window (connections
#                          are closed and refused), then start it again
#
# Prerequisites: the stack from docker-compose.prod.yml initialised the
# documented way (database, migrations, identity key: docs/DEPLOYMENT.md, or
# .github/scripts/compose-smoke-test.sh) with .env.production in the
# repository root. The overlay loadtest/docker-compose.loadtest.yml adds the
# fake AI provider and Locust on an internal network and points the API at
# the fake provider, so no paid AI provider is ever called.
#
# db-latency and db-partition change the PostgreSQL container's own network
# namespace and need a Linux Docker host with sudo, nsenter, tc and iptables
# (GitHub's ubuntu runners have them; Docker Desktop does not).
#
# Results: loadtest/results/PROFILE-FAULT/ (git-ignored): Locust CSV and HTML,
# metrics before and after, docker stats and pg_stat_activity samples, and
# summary.md / summary.json from loadtest/summarize.py, which also decides the
# exit status. Nothing is uploaded anywhere.
set -eu

profile="${1:?usage: sh loadtest/run.sh PROFILE [none|db-latency|db-partition|db-pause|db-stop]}"
fault="${2:-none}"
case "$fault" in none|db-latency|db-partition|db-pause|db-stop) ;; *) echo "unknown fault: $fault" >&2; exit 2 ;; esac

root="$(cd "$(dirname "$0")/.." && pwd)"
cd "$root"
[ -f .env.production ] || { echo "run from a repository with .env.production (see docs/DEPLOYMENT.md)" >&2; exit 2; }

results="$root/loadtest/results/$profile-$fault"
rm -rf "$results"
mkdir -p "$results"
export LOADTEST_RESULTS="$results" LOAD_PROFILE="$profile" LOADTEST_UID="$(id -u)" LOADTEST_GID="$(id -g)"
fault_at="${FAULT_AT:-20}"
fault_seconds="${FAULT_SECONDS:-30}"
# A frozen server keeps its connections open, so nothing on the client side
# notices: requests wait for as long as it stays frozen (documented in
# docs/PERFORMANCE.md). Every other run must finish each request within 35 s.
if [ "$fault" = db-pause ]; then
    export MAX_LATENCY_MS="${MAX_LATENCY_MS:-$(( (fault_seconds + 25) * 1000 ))}"
fi

dc() { docker compose -f docker-compose.prod.yml -f loadtest/docker-compose.loadtest.yml --env-file .env.production "$@"; }
# api_python CODE: run Python inside the API container (it can reach the fake
# provider and has METRICS_TOKEN in its environment; neither leaves it).
api_python() { dc exec -T api python -c "$1"; }
scrape() {
    api_python 'import os, urllib.request as u
print(u.urlopen(u.Request("http://127.0.0.1:8000/metrics",
      headers={"Authorization": "Bearer " + os.environ["METRICS_TOKEN"]}), timeout=10).read().decode())'
}
fake_requests() {
    api_python 'import json, urllib.request as u
print(json.load(u.urlopen("http://fake-ai:8099/stats", timeout=5))["requests"])' | tr -d '\r'
}
ready() {
    api_python 'import urllib.request as u
print(u.urlopen("http://127.0.0.1:8000/health/ready", timeout=10).status)' 2>/dev/null | tr -d '\r'
}

sampler_pid=""
fault_pid=""
pg_pid=""
netns() { sudo nsenter -t "$pg_pid" -n "$@"; }
clear_fault() {
    case "$fault" in
        db-latency) netns tc qdisc del dev eth0 root 2>/dev/null || true ;;
        db-partition) while netns iptables -D INPUT -p tcp --dport 5432 -j DROP 2>/dev/null; do :; done ;;
        db-pause) dc unpause postgres >/dev/null 2>&1 || true ;;
        db-stop) dc up -d --wait postgres >/dev/null 2>&1 || true ;;
    esac
}
cleanup() {
    [ -z "$sampler_pid" ] || kill "$sampler_pid" 2>/dev/null || true
    [ -z "$fault_pid" ] || kill "$fault_pid" 2>/dev/null || true
    clear_fault
}
trap cleanup EXIT

echo "== Stack with the load-test overlay (fake AI provider, Locust)"
dc build --quiet locust
dc up -d --wait fake-ai api
[ "$(ready)" = 200 ] || { echo "the API is not ready (initialise the stack first)" >&2; exit 1; }
if [ "$fault" = db-latency ] || [ "$fault" = db-partition ]; then
    pg_pid="$(docker inspect -f '{{.State.Pid}}' "$(dc ps -q postgres)")"
fi

# Settings the summary checks against, read from the running API.
budget="$(api_python 'import os; print(os.environ.get("AI_MAX_CALLS_PER_MINUTE", "30"))' | tr -d '\r')"
scrape > "$results/metrics-before.txt"
fake_before="$(fake_requests)"

echo "== Sampling docker stats and pg_stat_activity every ~2 s"
(
    project_filter="label=com.docker.compose.project=phishguard-prod"
    while :; do
        now="$(date +%s)"
        docker stats --no-stream --format "$now,{{.Name}},{{.CPUPerc}},{{.MemUsage}}" \
            $(docker ps -q --filter "$project_filter") >> "$results/resources.csv" 2>/dev/null || true
        row="$(timeout 3 docker compose -f docker-compose.prod.yml -f loadtest/docker-compose.loadtest.yml \
            --env-file .env.production exec -T postgres psql -U postgres -d phishguard -Atc \
            "select count(*), count(*) filter (where state = 'active'),
                    count(*) filter (where state like 'idle in transaction%')
               from pg_stat_activity where datname = 'phishguard' and usename = 'phishguard_app'" \
            2>/dev/null | tr -d '\r')" && echo "$now|$row" >> "$results/db.csv" || true
        sleep 1
    done
) &
sampler_pid=$!

case "$fault" in
    db-latency)
        echo "== Fault: +${DB_LATENCY_MS:-20} ms on every packet PostgreSQL sends (whole run)"
        netns tc qdisc add dev eth0 root netem delay "${DB_LATENCY_MS:-20}ms"
        ;;
    db-partition|db-pause|db-stop)
        echo "== Fault: $fault from ${fault_at}s for ${fault_seconds}s"
        (
            sleep "$fault_at"
            case "$fault" in
                db-partition) netns iptables -I INPUT -p tcp --dport 5432 -j DROP ;;
                db-pause) dc pause postgres >/dev/null ;;
                db-stop) dc stop -t 10 postgres >/dev/null 2>&1 ;;
            esac
            date +%s.%N | cut -c1-14 > "$results/fault-on"
            echo "   fault on at $(date +%T)"
            sleep "$fault_seconds"
            clear_fault
            # For db-stop this is when PostgreSQL is healthy again (dc up --wait).
            date +%s.%N | cut -c1-14 > "$results/fault-off"
            echo "   fault off at $(date +%T)"
        ) &
        fault_pid=$!
        ;;
esac

echo "== Locust profile $profile"
start="$(date +%s)"
locust_status=0
dc run --rm -T locust > "$results/locust.log" 2>&1 || locust_status=$?
end="$(date +%s)"
tail -n 25 "$results/locust.log"

[ -z "$fault_pid" ] || wait "$fault_pid" 2>/dev/null || true
fault_pid=""
kill "$sampler_pid" 2>/dev/null || true
sampler_pid=""
clear_fault

echo "== After the run"
recovered=""
i=0
while [ "$i" -lt 30 ]; do
    [ "$(ready)" = 200 ] && { recovered=yes; break; }
    i=$((i + 1)); sleep 2
done
[ -n "$recovered" ] || { echo "the API did not become ready again within 60 s" >&2; exit 1; }
echo "ok: ready again"
scrape > "$results/metrics-after.txt"
fake_after="$(fake_requests)"

cat > "$results/run.json" <<EOF
{"profile": "$profile", "fault": "$fault", "start": $start, "end": $end, "locust_exit": $locust_status,
 "fake_ai_before": $fake_before, "fake_ai_after": $fake_after, "ai_max_calls_per_minute": $budget,
 "fault_at": $fault_at, "fault_seconds": $fault_seconds,
 "fault_on": $(cat "$results/fault-on" 2>/dev/null || echo null),
 "fault_off": $(cat "$results/fault-off" 2>/dev/null || echo null)}
EOF
python3 loadtest/summarize.py "$results"
