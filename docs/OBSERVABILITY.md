# Observability

How to see what PhishGuard is doing in production: structured logs, Prometheus
metrics, health endpoints, and the alerts we recommend. Everything here is
built in and tested (`tests/test_observability.py`); the alert thresholds in
§ 5 are **recommendations to start from**, not measured guarantees.

Related: [ARCHITECTURE.md](ARCHITECTURE.md) · [SCALABILITY.md](SCALABILITY.md) ·
[PERFORMANCE.md](PERFORMANCE.md) · [DISASTER_RECOVERY.md](DISASTER_RECOVERY.md) ·
[SECURITY.md](SECURITY.md)

## 1. What exists

| Signal | Where | Notes |
|---|---|---|
| Structured logs | stdout/stderr of the API container, one JSON object per line | Allow-listed fields only (§ 2) |
| Correlation ID | `X-Request-ID` request and response header; `request_id` in every log line of that request | Client-supplied IDs are kept only if they match `^[A-Za-z0-9_-]{8,64}$`; anything else is replaced by a random one |
| Metrics | `GET /metrics` on the API, Prometheus text format | Off unless `METRICS_TOKEN` is set; bearer token required (§ 3) |
| Liveness | `GET /health`, `GET /health/live` | Process is up; never touches the database |
| Readiness | `GET /health/ready` | Database reachable, schema at head, row-level security and identity trust enforced (production) |
| Container health | Docker `HEALTHCHECK` in `Dockerfile` (API), `pg_isready` (PostgreSQL), nginx `/healthz` | `docker compose ps` shows `healthy`/`unhealthy` |
| Database posture | `flask --app wsgi db status` | Connectivity, revision, TLS, row security, identity trust, pool, size |

## 2. Logs

Every line is JSON with `timestamp` (UTC), `level`, `message` (an event name
such as `request_completed`) and only these optional fields: `request_id`,
`endpoint`, `method`, `status`, `processing_time_ms`, `error_type`,
`error_location`, `sqlstate`, `database`, `schema`, `duration_ms`,
`statement`, `deleted_rows`, `cutoff`, `retention_days`, `history_backend`,
`user_id`, `reason`, `permission`, `email_provider`. Any other attribute on a
log record is dropped by the formatter (`app/__init__.py`, `LOG_FIELDS`).

**Never logged** (verified by `TestLogs`): passwords, session tokens, cookies,
`Authorization` headers, CSRF tokens, the metrics token, identity assertions
or capabilities, analysed message text, submitted URLs and their query
strings, SQL parameters, exception messages (only the exception type and the
innermost frame). `request_completed` names the Flask endpoint, never the
path or query string. `statement` (slow-query log) is SQL text with
placeholders. `user_id` appears only on security events (authorization
denials, audit-related warnings), never on every request.

**Log injection:** values are JSON-encoded, so a newline or quote inside a
field cannot start a new line or field. The only client-controlled value that
is logged verbatim is the request ID, and only when it matches the pattern
above.

Event names worth knowing:

| Event | Level | Meaning |
|---|---|---|
| `request_completed` | INFO | One per request: endpoint, method, status, `processing_time_ms` |
| `unhandled_exception` | ERROR | A 500: `error_type` and `error_location` |
| `rate_limit_backend_unavailable` | ERROR | Shared counters unreachable; `reason`: `fail_closed` (503), `fallback_local`, `ai_skipped` |
| `rate_limit_backend_selected` | INFO | At start: `database` or `memory`, and the failure mode |
| `rate_limit_backend_per_process` | WARNING | Production running with per-process counters |
| `rate_limit_counters_purged` / `rate_limit_purge_failed` | INFO / WARNING | Housekeeping of expired counters |
| `ai_budget_exhausted` | WARNING | `reason`: `minute`, `day` or `user` |
| `ai_call_completed` / `ai_call_failed` | INFO / WARNING | `reason` is the outcome category (`timeout`, `rate_limited`, `connection`, `auth`, `provider_error`, `unexpected`, `parse_error`); `duration_ms` |
| `history_store_failed` | WARNING/ERROR | Analysis answered but not stored |
| `transaction_retried` | WARNING | Administrator change retried after a deadlock (`sqlstate`) |
| `slow_query` | WARNING | Statement slower than `DB_SLOW_QUERY_MS` |
| `readiness_database_unavailable` | WARNING | Readiness probe could not reach the database |
| `database_*` | various | Start-up checks: transport, row security, identity trust |
| `metrics_unauthorized` | WARNING | Wrong or missing metrics token |
| `audit` events | — | Stored in the `audit_events` table, not only in logs ([AUTHORIZATION.md](AUTHORIZATION.md)) |

Gunicorn's access log is off (it would repeat full request lines with query
strings); `request_completed` replaces it.

## 3. Metrics

### Enabling and scraping

1. Generate a token: `python -c "import secrets; print(secrets.token_urlsafe(32))"`
   (at least 32 characters; startup refuses shorter ones, and production
   refuses a token equal to `SECRET_KEY`). Store it in the platform's secret
   store as `METRICS_TOKEN`.
2. Scrape the API **directly on its private network**, e.g. Prometheus:

   ```yaml
   scrape_configs:
     - job_name: phishguard-api
       metrics_path: /metrics
       authorization:
         type: Bearer
         credentials_file: /etc/prometheus/phishguard-metrics-token
       static_configs:
         - targets: ["api:8000"]
   ```

3. The bundled nginx does **not** forward `/metrics` (it is neither `/api/*`
   nor `/health*`, so it falls through to the console). Do not add a public
   route to it. Without a token configured, `/metrics` answers 404.

Inside the container `PROMETHEUS_MULTIPROC_DIR=/tmp/metrics` (a RAM-backed
tmpfs) makes the numbers cover every Gunicorn worker: each worker writes its
samples there and a scrape merges them. Gunicorn empties the directory at
start (`on_starting`) and, when a worker exits (`child_exit`), retires its
gauges and folds its counters and histograms into `counter_archive.db` and
`histogram_archive.db`, so totals never go backwards and the directory holds
two archive files plus one set per live worker. Before this, every recycled
worker (`max_requests` = 1000) left about 30 KiB behind (measured: 3 KiB of
counters, 26 KiB of histograms), enough to fill the 16 MiB `/tmp` after
roughly 500 recycles, about half a million requests; a full tmpfs makes
writing a memory-mapped metrics page fail (SIGBUS). The master archives under
an exclusive `flock` on `.archive.lock`, and a scrape holds it shared, so a
scrape never sees a half-archived directory (`tests/test_observability.py`,
`TestDeadWorkerArchive`).

### Catalogue

No metric has a label derived from users, IP addresses, URLs, request IDs or
message content. `endpoint` is the Flask endpoint name (a fixed set, or
`unmatched` for unknown paths), so the number of series is bounded.

| Metric | Type | Labels | Meaning |
|---|---|---|---|
| `phishguard_build_info` | gauge | `version` | Always 1. `version` is the running release (`VERSION`, e.g. `1.0.0-rc.1`; `unknown` if the file is missing or malformed): check it after a deploy or rollback |
| `phishguard_http_requests_total` | counter | `endpoint`, `method`, `status_class` | Requests answered (`2xx`, `4xx`, `5xx`, ...) |
| `phishguard_http_request_duration_seconds` | histogram | `endpoint` | Time from the first `before_request` hook to the response |
| `phishguard_unhandled_exceptions_total` | counter | — | Requests that ended in a 500 |
| `phishguard_rate_limit_decisions_total` | counter | `scope`, `outcome` | `scope`: `analysis`, `analysis-user`, `auth:login`, `auth:register`, `auth:recovery`, `auth:password-change`, `mail:<purpose>`; `outcome`: `allowed`/`denied` |
| `phishguard_rate_limit_backend_errors_total` | counter | `action` | Shared counters unreachable: `closed` (503 answered), `local` (per-process fallback), `ai` (AI skipped) |
| `phishguard_ai_calls_total` | counter | `outcome` | Provider calls attempted: `ok`, `timeout`, `rate_limited`, `connection`, `auth`, `provider_error`, `unexpected`, `parse_error` |
| `phishguard_ai_skipped_total` | counter | `reason` | Calls not made: `minute`, `day`, `user` (budget used up), `unavailable` (budget not checkable) |
| `phishguard_ai_tokens_total` | counter | `kind` | Billed tokens, `input` / `output`, as reported by the provider |
| `phishguard_ai_call_duration_seconds` | histogram | — | Provider call duration, all outcomes |
| `phishguard_history_store_failures_total` | counter | — | Analyses answered but not stored |
| `phishguard_readiness_checks_total` | counter | `result` | Readiness answers: `ready` / `not_ready` |
| `phishguard_db_pool_connections` | gauge | `state` | `in_use` / `idle` connections, summed over live workers (updated after each request) |
| `phishguard_db_pool_overflow` | gauge | — | Connections beyond `DB_POOL_SIZE`, summed over live workers |

**AI cost.** Estimated spend =
`input tokens × input price + output tokens × output price` at the provider's
current price for the configured model. Example PromQL for the last 24 hours:
`sum(increase(phishguard_ai_tokens_total{kind="input"}[24h])) / 1e6 * <USD per million input tokens>`
plus the same for `output`. The provider's own usage console is the billing
source of truth.

**Database-side signals** (not exported by the application; use
`postgres_exporter` or the managed service's monitoring): connections by
`application_name = 'phishguard'`, `deadlocks`, transaction wraparound,
replication lag, disk usage, and dead tuples on
`phishguard_limits.counters` (the most write-heavy table).

## 4. Maintenance visibility

| Task | How you see it |
|---|---|
| Migrations | `flask db status` / `flask db current`; readiness is 503 with `schema: outdated` until applied |
| Retention purge (`flask history purge`) | Prints a dry run first; logs `deleted_rows`, `cutoff`, `retention_days` |
| Account clean-up (`flask auth cleanup`) | Prints counts; runs as the owner |
| Expired rate-limit counters | Purged automatically (every 5 minutes per process, 5 000 rows per batch): `rate_limit_counters_purged` |
| Identity key | `flask db identity-key status`; readiness shows `identity_trust` |
| Backups | `scripts/backup/` write a manifest and verify themselves ([DISASTER_RECOVERY.md](DISASTER_RECOVERY.md)) |

## 5. Recommended alerts (starting points, not guarantees)

Tune these against your own traffic. They are derived from the configured
limits and timeouts, not from production measurements.

| Alert | Condition (PromQL sketch) | Why |
|---|---|---|
| API down | `up{job="phishguard-api"} == 0` for 2 m, or `/health` failing | Nothing is served |
| Not ready | readiness 503 for 2 m (blackbox probe on `/health/ready`) | Database, schema or security posture |
| Server errors | `sum(rate(phishguard_http_requests_total{status_class="5xx"}[5m])) / sum(rate(phishguard_http_requests_total[5m])) > 0.02` for 10 m | Bugs or dependency failure |
| Unhandled exceptions | `increase(phishguard_unhandled_exceptions_total[15m]) > 0` | Every one is a bug |
| Latency | p95 of `phishguard_http_request_duration_seconds` for `analyze.analyze_message_route` > 2 s for 10 m (no AI) or > 12 s (AI on) | Saturation or slow database |
| Rate-limit store failing | `increase(phishguard_rate_limit_backend_errors_total[5m]) > 0` | With `closed`, users get 503; with `local`, limits multiply |
| AI budget nearly used | `sum(increase(phishguard_ai_calls_total[24h]))` > 80 % of `AI_MAX_CALLS_PER_DAY` | Analyses will soon run without AI |
| AI provider failing | `sum(rate(phishguard_ai_calls_total{outcome!="ok"}[10m])) / sum(rate(phishguard_ai_calls_total[10m])) > 0.2` | Outage, quota or bad key (`auth`) |
| History not stored | `increase(phishguard_history_store_failures_total[10m]) > 0` | Users get results that are not saved |
| Pool pressure | `phishguard_db_pool_overflow > 0` for 10 m, or `in_use` near `workers × (DB_POOL_SIZE + DB_MAX_OVERFLOW)` | Requests will wait `DB_POOL_TIMEOUT` and fail |
| Brute force | `sum(rate(phishguard_rate_limit_decisions_total{scope="auth:login",outcome="denied"}[5m])) > 1` | Credential stuffing; see also `auth.account_locked` audit bursts |
| Database | connections > 80 % of `max_connections`; disk > 80 %; any deadlocks; backup older than 26 h | Capacity and recovery |

## 6. Limitations

- Metrics are pulled; nothing is pushed or sent anywhere by the application.
- There is no distributed tracing; the request ID correlates one request's
  log lines, and is returned to the client for support cases.
- Metrics of the one-off `migrate` container (CLI commands) are not exported;
  their output and logs are the record.
- Per-worker gauges are updated after each request, so an idle worker reports
  its last values.

### Optional ML shadow telemetry (disabled by default)

| Metric | Description |
| --- | --- |
| `phishguard_ml_shadow_total` | Observational agreement/disagreement and unsupported/unavailable counts, labeled only by fixed outcome. |
| `phishguard_ml_shadow_duration_seconds` | Histogram of time spent in the optional bounded shadow evaluation. |

The model does not change the decision or write its prediction to history. Only
an operator can enable it by setting the model path, digest, and feature flag.
See [Phase 3](../pg_lab/PHASE3.md) for the local-only rollout and rollback steps.
These metrics do not measure accuracy, fraud prevalence, or drift without
independent ground-truth labels. The existing scrape authorization is unchanged.
