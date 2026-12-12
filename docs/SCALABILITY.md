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
| Request limits (per IP, per account, per sign-in scope) | PostgreSQL, schema `phishguard_limits` (migration 0005) | yes |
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

1. Each bucket is `HMAC-SHA256(key derived from SECRET_KEY, "<window start>|<scope key>")`.
   No IP address, user ID or email address is stored, logged or used as a
   metric label.
2. The windows are fixed and aligned to the epoch, using the database clock,
   so every instance agrees on them whatever its own clock says.
3. Rows are inserted or locked in a fixed order (`ORDER BY bucket`), so two
   requests that share buckets cannot deadlock.
4. If any bucket is full, nothing is counted and the function returns which
   one. Otherwise every bucket is incremented. A refused attempt therefore
   costs the client nothing extra, and AI budgets are never half-taken.
5. Expired rows are deleted opportunistically: one process runs a purge of at
   most 5000 rows (`FOR UPDATE SKIP LOCKED`) every 5 minutes.

Fixed windows allow up to twice a limit across a window boundary. This is
accepted risk R1 in [SECURITY.md](SECURITY.md).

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
- put a connection pooler in front. The request identity is
  transaction-local (`set_config(..., true)`), which transaction pooling
  needs. However, `statement_timeout` is passed as a startup option, which a
  pooler may drop. This has **not been tested**; verify both before relying
  on a pooler.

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
- Mutation checks for that suite:
  - With per-process counters in place of the shared ones, 11 tests fail.
  - With the row lock removed, the concurrency tests allow 8 requests where
    the limit is 7, and make 7 AI calls where the budget is 5.
- `loadtest/` covers the same guarantees under load: AI calls never exceed
  the budget, and every AI call reaches the fake provider. The CI smoke runs
  them on every push.
