# Scalability

How Phishing Guard behaves when it runs as more than one process, and what
limits that. Measured behaviour is in [PERFORMANCE.md](PERFORMANCE.md).
Failure behaviour is in [DISASTER_RECOVERY.md](DISASTER_RECOVERY.md) and
[OBSERVABILITY.md](OBSERVABILITY.md).

**Status:** implemented and tested locally and in CI on a single machine. It
has not been run with several hosts or a managed database, and Phishing
Guard is not deployed anywhere.

## 1. What is shared and what is not

| State | Where it lives | Shared across workers and instances |
|---|---|---|
| Analyses, accounts, sessions, audit events | PostgreSQL | yes |
| Request limits (per IP, per account, per sign-in scope) | PostgreSQL, schema `phishguard_limits` (migrations 0005, 0006) | yes |
| AI budgets (per minute, per day, per account per day) | PostgreSQL, same counters | yes |
| Metrics | per-worker files in `PROMETHEUS_MULTIPROC_DIR`, merged per instance | per instance (each instance is a scrape target) |
| nginx `limit_req` zones | nginx memory | per nginx instance |
| Configuration, secrets | environment | each instance gets the same values |

The API process keeps no other state between requests, so instances can be
added behind a load balancer. The one requirement is that every instance
points at the same database with the same `SECRET_KEY`. The rate-limit bucket
digests are keyed from `SECRET_KEY`, so instances with different keys would
count separately.

## 2. Why PostgreSQL counters and not Redis

| | PostgreSQL counters (chosen) | Redis |
|---|---|---|
| New service | none: the database is already required | one more stateful service to host, secure (TLS, AUTH, ACLs), monitor, back up and pay for |
| Atomic multi-limit check | one SQL function call takes every bucket or none, with row locks in a fixed order | a Lua script or `MULTI`; equally possible |
| Cost per limited request | one short transaction (`synchronous_commit = off`, so no WAL flush wait) | one round trip, in memory |
| Failure coupling | the limiter is down exactly when the database is down, and the database is needed for the request anyway | a second thing that can fail independently, needing its own fail-closed rules |
| Privacy | buckets are HMAC digests; row-level privileges like the rest of the schema | same digests possible; separate access control |
| Throughput ceiling | bounded by database write capacity (§ 5) | much higher |

The deciding point is that requests that reach a limit already need
PostgreSQL. A separate store would add a service, credentials and a failure
mode without removing the database from the request path. Redis becomes the
better choice when the counter writes are a measurable share of database
load, or when the limiter must answer during a database outage. Neither is
the case at this project's size (§ 5). The function interface
(`app/limits.py`: `take`, `allow`, `check`, `reserve_ai_call`) would let a
Redis backend be added without touching the callers.

## 3. The limits

| Scope (metric label) | Counted per | Setting, production default | Window | Endpoints |
|---|---|---|---|---|
| `analysis` | client network: the IPv4 address, or the /64 of an IPv6 address | `RATE_LIMIT` 60 | 1 min | `POST /api/analyze`, `POST /api/url-check` (checked before authentication) |
| `analysis-user` | signed-in account | `USER_RATE_LIMIT` 30 | 1 min | the same two endpoints |
| `auth:login`, `auth:register`, `auth:recovery` | client network | `AUTH_LOGIN_RATE_LIMIT` 10, `AUTH_REGISTER_RATE_LIMIT` 5, `AUTH_RECOVERY_RATE_LIMIT` 5 | 1 min | sign-in, registration, password and email recovery |
| `ai` | whole service, and per account (or client network when anonymous) | `AI_MAX_CALLS_PER_MINUTE` 30, `AI_MAX_CALLS_PER_DAY` 1000, `AI_MAX_CALLS_PER_USER_PER_DAY` 100 | 1 min, 1 day, 1 day | taken in one atomic step before each AI call |

nginx adds its own per-IP limits in front (`frontend/nginx/default.conf`).
Those hold per nginx instance only and are a first filter, not the
enforcement.

### How a limit is taken

`phishguard_limits.take(buckets, limits, windows)` is a `SECURITY DEFINER`
function. The runtime role can execute it but cannot touch the table.

1. Each bucket is `HMAC-SHA256(key derived from SECRET_KEY, "<window length>|<scope key>")`:
   one row per bucket, reused from window to window. No IP address, user ID
   or email address is stored, logged or used as a metric label.
2. Rows are inserted or locked in a fixed order (`ORDER BY bucket`), so two
   requests that share buckets cannot deadlock.
3. Only then is the database clock read. The windows are fixed and aligned
   to the epoch, so every instance agrees on them whatever its own clock
   says, and a row's window never moves backwards.
4. If any bucket is full, nothing is counted and the function returns which
   one. Otherwise every bucket is incremented. A refused attempt therefore
   costs the client nothing extra, and AI budgets are never half-taken.
5. Expired rows are deleted opportunistically: one process runs a purge of at
   most 5000 rows (`FOR UPDATE SKIP LOCKED`) every 5 minutes.

Fixed windows allow up to twice a limit across a window boundary. This is
accepted risk R1 in [SECURITY.md](SECURITY.md).

**Defect found and fixed (migration 0006, 2026-12-12).** Migration 0005 read
the clock *before* waiting for the row locks. Near a window boundary, a
caller with a stale time could get the lock after another caller had moved
the row into the next window. It then treated the row as empty, allowed the
request and moved the row back, and the next caller did the reverse.
Concurrent callers kept resetting the counter: 16 threads against a limit of
10 per 1 s window were allowed 79–101 requests in about three windows,
instead of at most 40. Nothing in the earlier tests or load runs crossed a
boundary under concurrency on one bucket, so they could not see it.
Migration 0006 reads the clock after the locks are held and never moves a
window backwards. `TestWindowBoundariesAndContention` fails on the 0005 body
(79 > 40) and passes on 0006.

### Algorithm review (2026-12-12)

The phase asked whether fixed windows should be replaced. The evidence:

| | Fixed window (kept) | Sliding-window counter | Token bucket / GCRA | Sliding log |
|---|---|---|---|---|
| Boundary burst | up to 2 × limit (measured: 5 + 5 within 0.5 s for a limit of 5) | about 1 × limit (approximation) | the configured burst, then the refill rate | none |
| Rows and writes per call | one row per bucket, one update | one row (two counts), one update | one row (a timestamp), one update | one row per request |
| Lock contention on a shared bucket | serialises on the row (§ 6.5 of PERFORMANCE.md) | same | same | same plus more rows |
| Atomic multi-bucket, all or none | yes (one function) | possible, more SQL | possible, more SQL | expensive |
| Daily AI budget semantics | an exact cap per UTC day | approximate | continuous refill: no calendar-day cap | exact |
| Operational complexity | lowest; one function, tested | moderate (new migration, new tests) | moderate; limits become rate + burst | high (table grows with traffic) |

**Recommendation: keep fixed windows** (with the 0006 fix). Replacing them
would not materially improve protection:
- the 2 × burst is bounded and measured. Per IP it is smoothed first by
  nginx `limit_req` (a leaky bucket: 30/min, burst 10 for analysis; 20/min,
  burst 10 for sign-in);
- sign-in bursts also meet Argon2id cost and the per-account lockout;
- for AI cost, the per-day budget doubles at a day boundary only within the
  30-per-minute budget, so a day boundary adds at most about 30 calls, and
  the provider's own spend limit is the outer cap;
- every alternative keeps the same row-lock contention, which is the real
  scaling limit (below).

If the boundary burst ever matters (for example a much tighter sign-in
limit), the next step is a sliding-window counter inside the same function:
same row, same locking, two counts instead of one. A token bucket fits
request limits but not a calendar-day spending cap.

**Contention (measured, PERFORMANCE.md § 6.5):** a bucket shared by every
caller serialises them. In this application that happens only for the two
global AI-budget rows, which every analysis reserves, even after the minute
budget is spent. At 16 concurrent callers on one row, the p99 of `take()` was
328 ms on a laptop; CI load runs never came close (PostgreSQL under a third
of a core). If analysis traffic grows by an order of magnitude, the first
remedy is to remember in each process, until the window ends, that the global
minute budget is spent, and skip the reservation. It is not implemented
because no run has needed it.

### When the counters cannot be reached

| | `RATE_LIMIT_FAILURE_MODE=closed` (production default) | `local` |
|---|---|---|
| Request limits | 503 for the limited endpoints | per-process counters (limits multiply by the process count) |
| AI budget | no AI call in either mode, and the analysis completes with the rule-based layers | same |
| Signal | ERROR log on every failure, plus `phishguard_rate_limit_backend_errors_total{action}` | same |

There is no silent fallback in production, and an outage never allows
unbudgeted AI calls.

## 4. Database connections

Each API process has its own pool: `DB_POOL_SIZE` 5 + `DB_MAX_OVERFLOW` 5.

```text
connections = instances × WEB_CONCURRENCY × (DB_POOL_SIZE + DB_MAX_OVERFLOW)
            + operator jobs (migrate, backups) + monitoring
```

The default instance (2 workers) can open 20 connections. PostgreSQL's default
`max_connections` is 100, so about four default instances fit with room for
operations. Beyond that:

- lower `DB_MAX_OVERFLOW` (the pool waits up to `DB_POOL_TIMEOUT`, 10 s, and
  then answers 503, which `tests/test_resilience.py` checks); or
- put a connection pooler in front, after reading § 4.1: PgBouncer has been
  tested, and it does **not** work with the default settings.

### 4.1 Connection poolers (PgBouncer)

**Decision: no connection pooler is supported, and none is enabled.**
Transaction pooling keeps row-level security and identity trust intact, but
it breaks other guarantees the application relies on (below). Size the
connection budget with the formula above instead.

Tested 2026-12-12 with PgBouncer 1.26.1 (PostgreSQL project apt repository)
in front of PostgreSQL 17, in an isolated CI job
(`.github/workflows/pgbouncer.yml`, runs 49013614133 and 49017417961): a throwaway server,
throwaway credentials, the runtime role through the pooler, the owner
direct. The job runs `tests/pooler_compat.py` and the whole PostgreSQL
suite through the pooler.

| Property | Transaction pooling | Session pooling | Consequence |
|---|---|---|---|
| `statement_timeout` sent as a libpq startup option (`DB_STATEMENT_TIMEOUT_MS`) | **refused**: `unsupported startup parameter in options: statement_timeout`; the application cannot connect | refused | With `ignore_startup_parameters = options` it connects, but **no statement timeout applies**: a blocked query holds a worker thread (the suite's timeout test fails) |
| `ALTER ROLE phishguard_app IN DATABASE … SET statement_timeout` | applied to new server connections | applied | The pooler-safe way to set it; the application would then send `DB_STATEMENT_TIMEOUT_MS=0` |
| psycopg's automatic prepared statements (5th execution) | **break** without `max_prepared_statements` (29 of 240 queries failed: `prepared statement "_pg3_0" already exists`, and the suite hung); work with `max_prepared_statements = 200` | work | Needs PgBouncer 1.21 or later with tracking on, or prepares disabled in the driver |
| Transaction-local identity (`set_config(…, true)`) | ends with the transaction; never reached another client | same | Holds |
| Session-level value set by one client of the runtime role | **visible to other clients** (10 of 10 fresh connections) | reset (`DISCARD ALL`), 0 of 10 | The application never sets these at session level and binds all four values in every transaction, so planted values granted nothing (verified). But "nothing outlives a transaction on a connection" no longer holds: two `TestConnectionPooling` tests fail by construction |
| Signature binding (backend PID, transaction start) | constant within every transaction | same | Holds: signed contexts and capabilities verified |
| Row-level security, identity trust, shared limits | **whole suite passed**: 541 tests with only the 3 tests above failing; then 543 of 543 with those 3 deselected | whole suite passed (545 of 545, only the statement-timeout test deselected) with a server pool of 60 | Holds |
| Client that disappears mid-transaction | locks released in 0.01–0.02 s | same | Holds |
| `pg_stat_ssl` transport probe (`flask db status`, readiness) | describes the pooler-to-PostgreSQL connection | same | **`transport: verified` no longer proves the application's own connection is encrypted** |
| Server pool smaller than the application's connections | shared | **clients wait** (`query_wait_timeout`); the suite stalled with 3 | Session pooling saves no connections |

What enabling a pooler would take, as a deliberate future change: set
`statement_timeout` as a role default and stop sending it at start-up; run
PgBouncer 1.21+ with `max_prepared_statements` (or disable driver
prepares); require TLS with certificate verification on **both** legs
and change the transport check to say which leg it saw; accept that
session-level state is shared between clients (or use session pooling,
which saves nothing); run this workflow against the exact configuration;
then decide. Until then, the formula and pool settings above are the
supported way to scale connections.

A database host that disappears without closing connections is detected
within about 10 s (`DB_TCP_USER_TIMEOUT_MS` and keepalives, see
[DATABASE.md](DATABASE.md)), so request threads are not held for the
kernel's retransmission limit (minutes).

## 5. What limits throughput

| Resource | Why | What to watch |
|---|---|---|
| API CPU | analysis is pure Python; Argon2id sign-ins are CPU and memory heavy (64 MiB each) | `container CPU`, `phishguard_http_request_duration_seconds` |
| Gunicorn threads | 2 workers × 4 threads = 8 requests in progress; slow AI calls (up to `REQUEST_TIMEOUT`, 10 s) hold a thread | request latency, queueing |
| Database writes | every analysis is one transaction; every limited request adds one or two short counter transactions | database CPU, `pg_stat_activity` |
| AI provider | the budgets cap calls; the provider's own rate limit answers 429 (never retried) | `phishguard_ai_calls_total{outcome}`, `phishguard_ai_skipped_total` |

Observed on a GitHub-hosted runner (see [PERFORMANCE.md](PERFORMANCE.md) for
the exact runs):
- In two saturation runs, the API refused requests over the per-IP limit at
  about 480–645 requests/s, with p99 16–30 ms. Every refusal was one
  `take()` transaction against PostgreSQL, which used about 27 % of a CPU on
  average.
- In those runs the API's two workers were CPU-bound (about 165–180 % CPU).
  The limiter was not the bottleneck.

These are single-machine observations, not a capacity claim for any
production environment.

## 6. Adding instances: checklist

- [ ] The same `SECRET_KEY`, `DB_IDENTITY_KEY` and database for every instance.
- [ ] The connection formula in § 4 stays below the server's limit.
- [ ] `TRUSTED_PROXY_COUNT` matches the real proxy chain on every instance,
      or clients can spoof their address and dodge per-IP limits (R10).
- [ ] Every instance is a separate Prometheus scrape target (`/metrics`
      with `METRICS_TOKEN`), and dashboards sum across instances.
- [ ] Keep nginx's per-IP limits as a first filter, and remember they are
      per nginx instance.
- [ ] Load-test the target configuration ([PERFORMANCE.md](PERFORMANCE.md))
      before relying on it.

## 7. Evidence

- `tests/test_shared_rate_limits.py` (PostgreSQL) covers:
  - no raw identifier in the database;
  - two application instances sharing one limit;
  - concurrent requests at the exact boundary;
  - the daily AI budget and per-account budget;
  - window expiry and purging;
  - backend outage and recovery, in both failure modes;
  - bypass attempts: switching endpoints or instances, rotating IPv6
    addresses inside one /64, `X-Forwarded-For` without a trusted proxy, and
    one account moving across addresses;
  - no AI call after exhaustion;
  - runtime-role privileges on the schema.
- `TestWindowBoundariesAndContention` (PostgreSQL): exactly 2 × limit
  across one boundary (R1, pinned), never more than one limit per window
  when 16 threads straddle boundaries, and overlapping bucket sets in
  different orders under 24 threads with no deadlock, no overshoot and
  all-or-none counting. `TestMigration` checks that 0006 changes only the
  function body (owner, settings and grants identical; counts kept across
  downgrade and upgrade).
- Mutation checks for that suite:
  - With the 0005 body of `take()`, the straddling test allows 79 where at
    most 40 are allowed.
  - With per-process counters in place of the shared ones, 11 tests fail.
  - With the row lock removed, the concurrency tests allow 8 requests where
    the limit is 7, and make 7 AI calls where the budget is 5.
- `loadtest/` covers the same guarantees under load: AI calls never exceed
  the budget, and every AI call reaches the fake provider. The CI smoke runs
  them on every push.
