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
saturation runs below, Locust used at most 84 % of one CPU while the API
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
| `db-stop` | `docker compose stop postgres` (10 s grace) for the same window, then `up --wait` | a database outage and restart: connections are closed, new ones refused |

## 4. What every run records and checks

`loadtest/run.sh` collects, into `loadtest/results/PROFILE-FAULT/`
(git-ignored):
- Locust CSV and HTML (throughput, p50/p95/p99, failures);
- status codes per endpoint;
- `/metrics` before and after (rate-limit decisions, backend errors, AI
  calls, skips and tokens, unhandled exceptions);
- `docker stats` (CPU, memory) and `pg_stat_activity` (connections of the
  runtime role) every ~2 s;
- a timeline of every request (`timeline.csv`: time, endpoint, status,
  duration), from which `summarize.py` derives a per-minute breakdown and,
  for fault runs, when the first error came, how many requests failed, and
  how long after the fault ended errors stopped and the API was ready again.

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

On GitHub: **Actions → Benchmark → Run workflow**, with a profile and a fault
(or `all`), or push a commit to `development` whose message contains
`[benchmark]`, which runs all ten profile/fault pairs on separate runners.
It runs only on each runner's own containers, with throwaway settings, and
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

### 6.3 Full set: CI run 49010507869 (commit `26ad3ed`, 2026-12-12)

Every profile and fault, one runner each (4 vCPU, 15 GiB RAM, Docker 28.0.4).
All ten jobs passed the checks in § 4. The limiter fix in migration 0006
(SCALABILITY.md § 3) came after this run; none of these runs crossed a window
boundary under concurrency on one bucket, so the fix does not change them.

| Profile / fault | Requests | req/s | p50 | p95 | p99 | max | Errors (5xx) | Status codes |
|---|---:|---:|---:|---:|---:|---:|---:|---|
| `normal` / none | 1 082 | 6.02 | 13 ms | 320 ms | 330 ms | 368 ms | 0 | 200 × 1 064, 201 × 18 |
| `ramp` / none | 4 610 | 15.35 | 10 ms | 83 ms | 320 ms | 548 ms | 0 | 200 × 4 520, 201 × 90 |
| `spike` / none | 2 220 | 12.33 | 20 ms | 2 000 ms | 4 000 ms | 5 037 ms | 0 | 200 × 2 130, 201 × 90 |
| `sustained` / none (15 min) | 10 936 | 12.15 | 11 ms | 89 ms | 330 ms | 370 ms | 0 | 200 × 10 900, 201 × 36 |
| `saturation` / none | 14 316 | 475.91 | 9 ms | 14 ms | 21 ms | 1 028 ms | 0 | 200 × 60, 201 × 5, 429 × 14 251 |
| `fault` / none (baseline) | 489 | 4.89 | 11 ms | 320 ms | 330 ms | 364 ms | 0 | 200 × 476, 201 × 13 |
| `normal` / db-latency (20 ms per packet) | 969 | 5.38 | 440 ms | 840 ms | 880 ms | 988 ms | 0 | 200 × 951, 201 × 18 |
| `fault` / db-partition | 387 | 3.87 | 14 ms | 5 200 ms | 19 000 ms | 22 475 ms | 24 (6.2 %) | 200 × 350, 201 × 13, 503 × 24 |
| `fault` / db-pause | 367 | 3.67 | 17 ms | 6 400 ms | 30 000 ms | 30 339 ms | 10 (2.7 %) | 200 × 344, 201 × 13, 503 × 10 |
| `fault` / db-stop | 496 | 4.96 | 9 ms | 320 ms | 370 ms | 513 ms | 129 (26 %) | 200 × 354, 201 × 13, 503 × 129 |

Fault effects, from the request timeline (seconds; "after end" counts from
the moment `run.sh` finished clearing the fault):

| Fault | Fault window | First error after start | Failed requests | Slowest during fault | Errors stopped after end | First success after end | Ready again after end |
|---|---:|---:|---:|---:|---:|---:|---:|
| db-partition (`iptables DROP`) | 30.0 | 6.9 | 24 | 22.5 | 0.6 | 0.0 | 0.0 |
| db-pause (frozen, connections open) | 30.1 | 5.8 | 10 | 29.7 | 0.0 | 0.0 | 0.0 |
| db-stop (stopped, then restarted) | 35.7 ¹ | 0.7 | 129 | 0.4 | 0.0 | 0.2 | 0.4 |

¹ Includes about 5.7 s for PostgreSQL to start and report healthy.

Rate limits and AI budget:

| Run | AI calls (all reached the fake provider) | Budget for the windows spanned | Analyses that skipped AI (minute budget spent) | Limit decisions | Limiter backend errors |
|---|---:|---:|---:|---|---|
| normal | 120 | 120 (4 × 30) | 175 | 524 allowed | none |
| ramp | 176 | 180 (6 × 30) | 950 | 2 224 allowed | none |
| spike | 104 | 120 (4 × 30) | 461 | 1 065 allowed | none |
| sustained | 480 | 480 (16 × 30) | 2 216 | 5 388 allowed | none |
| saturation | 0 (URL checks only) | — | — | 60 allowed, 14 252 denied | none |
| db-latency | 120 | 120 (4 × 30) | 122 | 486 allowed | none |
| db-partition | 63 | 90 (3 × 30) | 2 | 158 allowed | 15, all `closed` |
| db-pause | 69 | 90 (3 × 30) | 20 | 164 allowed | 8, all `closed` |
| db-stop | 64 | 90 (3 × 30) | 13 | 155 allowed | 79, all `closed` |

Resources (mean / max CPU, % of one core; max memory; runtime-role
connections from `pg_stat_activity`):

| Run | API | PostgreSQL | DB connections (max) |
|---|---|---|---:|
| normal | 9.4 / 43.3 %, 308 MiB | 3.3 / 8.3 %, 62 MiB | 4 |
| ramp | 24.0 / 120.3 %, 282 MiB | 6.0 / 16.1 %, 85 MiB | 6 |
| spike | 29.1 / 372.9 %, 550 MiB | 7.9 / 31.0 %, 90 MiB | 8 |
| sustained | 17.9 / 116.6 %, 310 MiB | 5.5 / 13.2 %, 84 MiB | 5 |
| saturation | 204.1 / 229.9 %, 184 MiB | 32.4 / 79.0 %, 60 MiB | 5 |
| db-latency | 13.3 / 60.5 %, 205 MiB | 4.5 / 10.3 %, 85 MiB | 8 |
| db-partition | 5.2 / 31.8 %, 288 MiB | 2.3 / 8.1 %, 94 MiB | 13 |
| db-pause | 7.4 / 109.3 %, 209 MiB | 2.3 / 11.5 %, 75 MiB | 8 |
| db-stop | 11.3 / 101.4 %, 332 MiB | 2.3 / 8.2 %, 65 MiB | 7 |

What these show (measured on this runner, not capacity figures):
- **Ramp:** latency did not bend up to the top step (100 clients, about
  30 requests/s): p95 fell from 324 ms in the first minute (dominated by
  analyses waiting 300 ms for the fake AI) to 64 ms at the top, as more
  analyses skipped AI once the minute budget was spent.
- **Spike:** no request failed, but the jump to 100 clients pushed p95 to
  2.5 s in the spike minute, and registration (one Argon2id hash each) to a
  p50 of 2.3 s. The API used up to 3.7 cores and 550 MiB. Password hashing,
  not the database (31 % of a core at most), was the bottleneck. p95 was
  back to 331 ms the minute after.
- **Sustained:** 15 minutes at about 12 requests/s with p95 between 64 and
  91 ms in every minute after the first, no errors, and memory flat at about
  310 MiB (workers are recycled after 1 000 requests).
- **AI budget:** never exceeded in any run. Normal, db-latency and sustained
  used exactly the budget of every window they spanned.
- **db-latency:** 20 ms added to every packet from PostgreSQL raised the
  median from 13 to 440 ms (requests make several round trips), with no
  errors.
- **db-stop:** the API failed fast. A stopped server refuses connections, so
  requests got a 503 in at most 0.4 s and the API served requests again
  0.2 s after PostgreSQL was back. Pooled connections to the old server were
  replaced without a restart (`pool_pre_ping`).
- **db-pause:** the frozen server still acknowledged TCP, so the API's
  keepalives and `DB_TCP_USER_TIMEOUT_MS` did not fire, and the database's
  own `statement_timeout` cannot run while it is frozen. Requests that held a
  connection waited for the whole freeze (up to 29.7 s, inside nginx's 35 s
  `proxy_read_timeout`). The first 503 came 5.8 s into the freeze, which
  fits the 5 s `DB_CONNECT_TIMEOUT` for a new connection (not traced per
  request). `/health/live` stayed fast (p99 7 ms). This is accepted
  risk R23.
- **Saturation:** the run stayed inside one window, and exactly 60 requests
  got through.

### 6.4 Repeat after migration 0006: CI run 49017417900 (commit `fc5e5df`, 2026-12-12)

The same ten jobs after the limiter fix and the release-version change. All
passed. Single runs again; compare with § 6.3 for run-to-run variation.

| Profile / fault | Requests | req/s | p50 | p95 | p99 | max | 5xx | AI calls / budget |
|---|---:|---:|---:|---:|---:|---:|---:|---|
| normal | 1 105 | 6.13 | 12 ms | 320 ms | 330 ms | 366 ms | 0 | 103 / 120 |
| ramp | 4 588 | 15.27 | 15 ms | 98 ms | 330 ms | 464 ms | 0 | 151 / 180 |
| spike | 2 232 | 12.39 | 13 ms | 1 800 ms | 3 200 ms | 3 739 ms | 0 | 105 / 120 |
| sustained (15 min) | 10 906 | 12.12 | 12 ms | 95 ms | 330 ms | 381 ms | 0 | 471 / 480 |
| saturation | 14 174 | 471.67 | 9 ms | 15 ms | 35 ms | 977 ms | 0 | — |
| fault / none | 493 | 4.93 | 16 ms | 330 ms | 350 ms | 388 ms | 0 | 76 / 90 |
| normal / db-latency | 981 | 5.44 | 440 ms | 830 ms | 870 ms | 989 ms | 0 | 91 / 150 |
| fault / db-partition | 380 | 3.80 | 14 ms | 7 500 ms | 19 000 ms | 22 671 ms | 23 | 74 / 90 |
| fault / db-pause | 368 | 3.68 | 13 ms | 5 000 ms | 29 981 ms | 29 981 ms | 7 | 58 / 90 |
| fault / db-stop | 487 | 4.88 | 13 ms | 330 ms | 340 ms | 372 ms | 131 | 71 / 90 |

- **Saturation** crossed a minute boundary this time: 120 requests got
  through (two windows of 60), the accepted R1 behaviour and no more; the
  other 14 049 were refused, and the API's and Locust's counts agree.
- **Fault recovery** matched § 6.3: partition, first error after 7.5 s,
  ready again 0.7 s after the end; pause, slowest request 30.0 s, back at
  once; stop, first error after 0.1 s, first success 0.2 s and ready 0.3 s
  after PostgreSQL was back.
- **Spike** was slightly better (p95 1.8 s against 2.0 s; registration p50
  1.9 s against 2.3 s); the API peaked at 3.4 cores and 637 MiB.
- The CI smoke-test saturation run of the same commit answered 668
  requests/s with exactly 60 allowed.

### 6.5 `take()` contention, local microbenchmark (2026-12-12)

A Windows laptop with PostgreSQL 17 on the same machine, calling
`PostgresRateLimiter.take()` from N threads for 4 s (one connection each,
limits too high to refuse). This shows how the limiter behaves when many
requests share one row, which in production happens only for the global AI
budget buckets.

| Buckets per call | Threads | calls/s | p50 | p95 | p99 |
|---|---:|---:|---:|---:|---:|
| one per thread (no sharing) | 1 / 8 / 16 | 576 / 1 064 / 1 044 | 1.6 / 4.4 / 8.9 ms | 2.9 / 28.6 / 52.6 ms | 3.4 / 66.4 / 98.8 ms |
| one bucket shared by all | 1 / 8 / 16 | 605 / 804 / 742 | 1.6 / 2.5 / 2.8 ms | 2.8 / 20.0 / 34.2 ms | 3.5 / 106.6 / 327.7 ms |
| shared + own (like an AI reservation) | 1 / 8 / 16 | 668 / 842 / 665 | 1.4 / 2.8 / 3.9 ms | 2.6 / 18.4 / 48.4 ms | 3.0 / 157.6 / 658.2 ms |

A shared row serialises its callers: throughput stops growing and the tail
grows with concurrency. Every analysis reserves AI budget (two global rows
and one per-account row), even after the minute budget is spent. This did
not limit any CI run (PostgreSQL stayed under a third of a core), but it is
the first thing to revisit if analysis traffic grows by an order of
magnitude ([SCALABILITY.md](SCALABILITY.md) § 5).

### 6.6 Not yet measured

- Any run against the intended production platform or a managed database.
- Several API instances behind one load balancer.
- Medians over several runs: each profile has run twice (§§ 6.3–6.4), and
  shared runners vary by up to about 40 % between runs (saturation
  throughput 472–668 requests/s on the same code).
