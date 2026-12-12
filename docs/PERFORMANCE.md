# Performance and load testing

How Phishing Guard is load-tested, and the measurements taken so far. Every
number here comes from a run recorded below. **None of them is a production
capacity figure:** they describe one GitHub-hosted runner running the whole
stack (database, API, proxy, load generator) at once.

Related: [SCALABILITY.md](SCALABILITY.md) (shared limits, connections),
[OBSERVABILITY.md](OBSERVABILITY.md) (the metrics these runs read).

## 1. Tooling and why

**Locust** (`loadtest/locustfile.py`, version pinned and hash-locked in
`loadtest/requirements.lock`) was chosen over k6 for three reasons:
- the scenarios need stateful clients (register, keep a session cookie and
  CSRF token, then analyse), which is ordinary Python here;
- it installs with pip from a hash lock, like the rest of the project, so no
  separate binary is downloaded;
- the team already maintains Python.

k6 generates more load per CPU. That has not been the limit so far: in the
saturation run below, Locust used under 70 % of one CPU while the API
was saturated.

## 2. Setup

```text
 Locust ──► api:8000 (Gunicorn 2 workers × 4 threads, APP_ENV=production)
   │            ├──► PostgreSQL 17 (TLS verify-full, RLS, shared limits, fail closed)
   │            └──► fake-ai:8099 (tests/fake_ai_provider.py, 300 ms per call)
   └── internal Docker network "loadtest": no route outside the host
```

- **The stack** is `docker-compose.prod.yml`, unchanged, plus the overlay
  `loadtest/docker-compose.loadtest.yml`. The overlay adds the fake AI
  provider and Locust, opens registration for throwaway accounts, and sets
  `ANTHROPIC_BASE_URL` to the fake provider.
- **No paid AI provider is ever called.** The key in the overlay is not a
  credential, and every run checks that the API's AI-call count equals the
  fake provider's request count.
- **Locust targets the API directly,** not nginx, so the numbers describe the
  application rather than nginx's own per-IP limit. Each simulated client
  sends the `X-Forwarded-For` value nginx would add, from 10.64.0.0/10 with
  a random starting point per run, so per-IP limits apply per client as they
  would in production.
- **Accounts** are created through registration
  (`load-<random>@loadtest.invalid`) with production Argon2id settings.

## 3. Scenarios

| Profile | Shape | Purpose |
|---|---|---|
| `smoke` | 10 clients, 40 s | every endpoint answers; CI on each push |
| `normal` | 20 clients, 3 min | typical mix |
| `ramp` | 10 → 25 → 50 → 75 → 100 clients, 1 min each | where latency bends |
| `spike` | 10 → 100 → 10 clients, 1 min each | burst and recovery |
| `sustained` | 40 clients, 15 min | drift, leaks, purge behaviour |
| `saturation` | 5 clients behind one address, no think time | the per-IP limit under pressure |
| `fault` | 15 clients, 100 s | steady load while a fault is injected |

The client mix has three kinds of user:
- probes (`/health/live`, `/health/ready`);
- analysts, who register, then run analyses, URL checks, history and session
  reads with 2–5 s think time;
- sign-in users, with an Argon2id sign-in every 6–10 s.

Faults (`sh loadtest/run.sh PROFILE FAULT`) are applied inside the
PostgreSQL container's own network namespace. They need a Linux Docker host
with `sudo`, `nsenter`, `tc` and `iptables`; GitHub's ubuntu runners have
them, and Docker Desktop does not.

| Fault | How | What it simulates |
|---|---|---|
| `db-latency` | `tc netem delay DB_LATENCY_MS` (default 20 ms) on every packet PostgreSQL sends | a database further away |
| `db-partition` | `iptables DROP` on port 5432 for 30 s, from 20 s | a vanished host or network partition; the shared limiter is unreachable |
| `db-pause` | `docker compose pause postgres` for the same window | a frozen server that keeps connections open (R23 in SECURITY.md) |

## 4. What every run records and checks

`loadtest/run.sh` collects, into `loadtest/results/PROFILE-FAULT/`
(git-ignored):
- Locust CSV and HTML (throughput, p50/p95/p99, failures);
- status codes per endpoint;
- `/metrics` before and after (rate-limit decisions, backend errors, AI
  calls, skips and tokens, unhandled exceptions);
- `docker stats` (CPU, memory) and `pg_stat_activity` (connections of the
  runtime role) every ~2 s.

`loadtest/summarize.py` writes `summary.md` and fails the run if:
- there was an unhandled exception;
- a 5xx other than 503, or a connection error, reached a client;
- a 503 occurred without an injected fault;
- the API's AI calls differ from what the fake provider received;
- AI calls exceeded the per-minute budget for the windows spanned;
- saturation produced no 429;
- a request took longer than 35 s.

429 is not a failure: it is a limit doing its job. Each of these checks is
proven to trip in `tests/test_loadtest_summary.py`.

## 5. Reproducing

On a Linux machine with Docker:

```bash
sh .github/scripts/throwaway-settings.sh /tmp/admin-password   # or your own .env.production
export COMPOSE_FILE=docker-compose.prod.yml
docker compose --env-file .env.production build api web
sh .github/scripts/compose-smoke-test.sh /tmp/admin-password   # initialises the stack
sh loadtest/run.sh smoke
sh loadtest/run.sh saturation
sh loadtest/run.sh fault db-partition
cat loadtest/results/*/summary.md
docker compose -f docker-compose.prod.yml -f loadtest/docker-compose.loadtest.yml \
    --env-file .env.production down --volumes --remove-orphans   # LOADTEST_RESULTS=/tmp in the environment
```

On GitHub: **Actions → Benchmark → Run workflow**, with a profile and a fault.
It runs only on that runner's own containers, with throwaway settings, and
writes the summary to the run page.

Do not point `loadtest/` at a shared, staging or production system: the
fault injection changes the local PostgreSQL container's network, and the
overlay weakens settings on purpose (R26).

## 6. Results

Environment for every run: GitHub-hosted `ubuntu-24.04` runner (the job log
records vCPU and RAM in the benchmark workflow). The whole stack and the load
generator share it, and the API runs with the production defaults
(2 workers × 4 threads, 1 GiB memory limit). Results from another machine
will differ.

### 6.1 CI run 49004510602 (commit `2a87785`, 2026-12-12)

| Run | Requests | req/s | p50 | p95 | p99 | max | Status codes |
|---|---:|---:|---:|---:|---:|---:|---|
| `smoke` / none | 126 | 3.18 | 14 ms | 330 ms | 376 ms | 377 ms | 200 × 117, 201 × 9 |
| `saturation` / none | 19 366 | 644.8 | 7 ms | 11 ms | 16 ms | 794 ms | 200 × 60, 201 × 5, 429 × 19 301 |
| `fault` / db-partition | 377 | 3.76 | 15 ms | 6 900 ms | 19 000 ms | 21 977 ms | 200 × 332, 201 × 13, 429 × 5, 503 × 27 |

Limits and AI:
- **smoke:** 26 AI calls, all received by the fake provider (budget 30/min,
  one window); no limit reached.
- **saturation:** the per-IP limit allowed exactly 60 analysis requests. The
  API counted 19 302 refusals and Locust recorded 19 301 responses of 429;
  the difference of one is most likely a request still in flight when Locust
  stopped. No AI calls, since URL checks do not use AI.
- **fault:**
  - 77 AI calls in 3 minute windows (budget 90), and 7 analyses skipped AI
    once the minute budget was spent;
  - 17 limiter backend errors, all handled as `closed` (503);
  - the API was ready again after the partition.
  - The 5 × 429 came from a harness bug, since fixed: each run restarted its
    client addresses at the same point, so the first client inherited the
    address the saturation run had just exhausted.

Resources (mean / max CPU, % of one core; max memory):

| Run | API | PostgreSQL | fake AI | Locust | DB connections (runtime role, max) |
|---|---|---|---|---|---|
| smoke | 12.8 / 85.3 %, 456 MiB | 1.9 / 7.8 %, 61 MiB | 10.9 / 24.4 % | 0.5 / 0.9 % | 6 |
| saturation | 180.6 / 198.4 %, 197 MiB | 26.0 / 34.5 %, 62 MiB | 11.1 / 29.5 % | 66.9 / 69.7 % | 8 |
| db-partition | 8.3 / 95.3 %, 491 MiB | 1.7 / 6.8 %, 93 MiB | 11.1 / 23.0 % | 0.7 / 1.4 % | 12 |

What these show:
- **Normal mix:** 10 clients ran with no failures, a p95 of 330 ms and a
  slowest request of 377 ms, which includes analyses waiting 300 ms for the
  fake AI provider. The per-endpoint breakdown is on the run's summary page.
- **Saturation:**
  - The two API workers were CPU-bound (about 2 cores) while answering
    about 645 refusals per second. Each refusal was one `take()` transaction
    in PostgreSQL, which stayed at about a quarter of a core.
  - Exactly 60 requests got through, so the limit held under
    pressure.
- **Partition:**
  - Requests that needed the database during the 30 s partition failed with
    a controlled 503 in at most about 22 s, instead of hanging until the
    partition ended.
  - The `DB_TCP_USER_TIMEOUT_MS` change (commit `dc8cf38`) is what bounds
    this. A run without it has not been made.
- **Memory:** the API used up to 491 MiB of its 1 GiB limit, mostly Argon2id
  (64 MiB per concurrent hash).

### 6.2 CI run 49006801706 (commit `3a78506`, 2026-12-12)

This was the same workload after two fixes: random client addresses per run,
and dead-worker metric archiving.

| Run | Requests | req/s | p50 | p95 | p99 | max | Status codes |
|---|---:|---:|---:|---:|---:|---:|---|
| `smoke` / none | 129 | 3.27 | 18 ms | 340 ms | 370 ms | 383 ms | 200 × 120, 201 × 9 |
| `saturation` / none | 14 473 | 481.7 | 9 ms | 14 ms | 30 ms | 362 ms | 200 × 120, 201 × 5, 429 × 14 348 |
| `fault` / db-partition | 390 | 3.91 | 17 ms | 6 700 ms | 15 000 ms | 18 555 ms | 200 × 352, 201 × 13, 503 × 25 |

- **smoke:** 30 AI calls, all received by the fake provider (budget 30/min,
  2 windows).
- **saturation:**
  - 120 requests got through. The run crossed a minute boundary, so it
    used two fixed windows of 60 each: the accepted R1 behaviour, at
    most twice the limit across a boundary.
  - All 14 348 other attempts were refused, and the API and Locust counts
    agree exactly.
- **fault:**
  - 53 AI calls in 2 windows (budget 60), and 38 analyses skipped AI once
    the minute budget was spent;
  - 19 limiter backend errors handled as `closed`;
  - 25 × 503 during the partition, the slowest request 18.6 s;
  - no stray 429 this time.

Resources (mean / max CPU, % of one core; max memory):

| Run | API | PostgreSQL | fake AI | Locust | DB connections (max) |
|---|---|---|---|---|---|
| smoke | 18.0 / 109.8 %, 223 MiB | 2.1 / 6.5 %, 61 MiB | 14.0 / 27.7 % | 0.5 / 0.8 % | 6 |
| saturation | 165.7 / 217.5 %, 197 MiB | 26.8 / 39.7 %, 60 MiB | 15.8 / 39.1 % | 64.2 / 68.7 % | 7 |
| db-partition | 6.0 / 33.8 %, 211 MiB | 2.2 / 8.7 %, 98 MiB | 10.9 / 27.9 % | 0.7 / 1.4 % | 15 |

Between the two runs:
- **Saturation throughput** varied by about 25 % (645 against 482
  requests/s). The API's maximum memory varied by about a factor of two
  (456 against 223 MiB in smoke), depending on how many Argon2id hashes
  overlapped.
- **Shared runners vary.** Treat single runs as indications, and compare
  medians of several runs before drawing conclusions.

### 6.3 Not yet measured

The `normal`, `ramp`, `spike` and `sustained` profiles, and the `db-latency`
and `db-pause` faults, exist but have not been run. They start by hand from
the Benchmark workflow. A run against the intended production platform is
also needed before launch.
