"""Prometheus metrics: low-cardinality counters and histograms, served on a protected endpoint.

Why prometheus_client (the only dependency this adds): the text exposition
format every monitoring stack scrapes, and -- the hard part -- correct
aggregation across Gunicorn worker processes (``PROMETHEUS_MULTIPROC_DIR``),
which a hand-written exporter would get wrong. Pure Python, no transitive
dependencies.

What is never a label: user IDs, email addresses, IP addresses, session or
request IDs, URLs, query strings or message text. Labels are drawn from small
fixed sets (Flask endpoint names, HTTP method, status class, outcome names),
so the number of series stays bounded whatever clients send.

``GET /metrics`` is off unless METRICS_TOKEN is configured; then it needs
``Authorization: Bearer <METRICS_TOKEN>`` (compared in constant time). The
bundled nginx never forwards ``/metrics``: scrape the API container directly
on its private network (docs/OBSERVABILITY.md).

Multi-process mode: when PROMETHEUS_MULTIPROC_DIR is set (the container sets
it), every worker writes its samples to files there and a scrape merges them
(gunicorn.conf.py clears the directory at start and retires dead workers'
gauges). Without it (development, tests) metrics are per process.
"""

from __future__ import annotations

import hmac
import os
import time
from collections.abc import Iterator
from contextlib import contextmanager

from flask import Blueprint, Flask, Response, current_app, g, request
from prometheus_client import (
    CONTENT_TYPE_LATEST,
    CollectorRegistry,
    Counter,
    Gauge,
    Histogram,
    disable_created_metrics,
    generate_latest,
)
from werkzeug.exceptions import NotFound, Unauthorized

from app.auth.policy import public_endpoint
from app.version import __version__

MULTIPROCESS = bool(os.environ.get("PROMETHEUS_MULTIPROC_DIR", "").strip())
if MULTIPROCESS:
    # Samples are written as soon as a metric exists; CLI processes (no
    # Gunicorn on_starting hook) need the directory too.
    os.makedirs(os.environ["PROMETHEUS_MULTIPROC_DIR"].strip(), mode=0o700, exist_ok=True)
# One "*_created" timestamp series per counter and label set doubles the series
# count for no alerting value (and multi-process mode omits them anyway).
disable_created_metrics()
METHODS = frozenset({"GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS", "HEAD"})

BUILD_INFO = Gauge(
    "phishguard_build_info", "Always 1; the version label is the running release (the VERSION file).",
    ["version"], multiprocess_mode="livemax",
)
HTTP_REQUESTS = Counter(
    "phishguard_http_requests_total", "HTTP requests answered, by Flask endpoint, method and status class.",
    ["endpoint", "method", "status_class"],
)
HTTP_DURATION = Histogram(
    "phishguard_http_request_duration_seconds", "Time to answer a request, by Flask endpoint.",
    ["endpoint"], buckets=(0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1.0, 2.5, 5.0, 10.0, 30.0),
)
UNHANDLED_EXCEPTIONS = Counter(
    "phishguard_unhandled_exceptions_total", "Requests that ended in an unexpected exception (HTTP 500).",
)
RATE_LIMIT_DECISIONS = Counter(
    "phishguard_rate_limit_decisions_total", "Rate-limit decisions, by limit scope and outcome.",
    ["scope", "outcome"],
)
RATE_LIMIT_BACKEND_ERRORS = Counter(
    "phishguard_rate_limit_backend_errors_total",
    "Shared rate-limit store unavailable, by what happened: closed (503), local (per-process fallback), "
    "ai (AI skipped).",
    ["action"],
)
AI_CALLS = Counter(
    "phishguard_ai_calls_total", "AI provider calls attempted, by outcome (ok, timeout, rate_limited, "
    "connection, auth, provider_error, unexpected, parse_error).", ["outcome"],
)
AI_SKIPPED = Counter(
    "phishguard_ai_skipped_total", "AI calls not made, by reason (minute, day, user budget used up; "
    "unavailable: the budget could not be checked).", ["reason"],
)
AI_TOKENS = Counter("phishguard_ai_tokens_total", "Tokens billed by the AI provider, by kind.", ["kind"])
AI_DURATION = Histogram(
    "phishguard_ai_call_duration_seconds", "AI provider call duration (all outcomes).",
    buckets=(0.25, 0.5, 1.0, 2.0, 4.0, 8.0, 12.0, 20.0, 30.0),
)
ML_SHADOW_OUTCOMES = Counter(
    "phishguard_ml_shadow_total", "Observational candidate vs deterministic rule level.",
    ["outcome"],
)
ML_SHADOW_DURATION = Histogram(
    "phishguard_ml_shadow_duration_seconds", "Bounded local shadow inference duration.",
    buckets=(0.001, 0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 1.0),
)
HISTORY_STORE_FAILURES = Counter(
    "phishguard_history_store_failures_total", "Analyses answered but not stored (storage unavailable).",
)
READINESS_CHECKS = Counter(
    "phishguard_readiness_checks_total", "Readiness probes answered, by result.", ["result"],
)
DB_POOL_CONNECTIONS = Gauge(
    "phishguard_db_pool_connections", "Database connections per state, summed over live workers.",
    ["state"], multiprocess_mode="livesum",
)
DB_POOL_OVERFLOW = Gauge(
    "phishguard_db_pool_overflow", "Connections opened beyond DB_POOL_SIZE, summed over live workers.",
    multiprocess_mode="livesum",
)

metrics_bp = Blueprint("metrics", __name__)


def status_class(status: int) -> str:
    return f"{status // 100}xx" if 100 <= status < 600 else "other"


def record_limiter_event(kind: str, detail: str) -> None:
    """Sink for app.limits.RateLimiter events."""
    if kind == "decision":
        scope, _, outcome = detail.rpartition(":")
        RATE_LIMIT_DECISIONS.labels(scope=scope or "unknown", outcome=outcome).inc()
    elif kind == "backend_error":
        RATE_LIMIT_BACKEND_ERRORS.labels(action=detail).inc()


def record_ai_call(outcome: str, duration: float, input_tokens: int, output_tokens: int) -> None:
    """Sink for app.services.threat_classifier AI call events."""
    AI_CALLS.labels(outcome=outcome).inc()
    AI_DURATION.observe(duration)
    if input_tokens:
        AI_TOKENS.labels(kind="input").inc(input_tokens)
    if output_tokens:
        AI_TOKENS.labels(kind="output").inc(output_tokens)


def record_ai_skipped(reason: str) -> None:
    AI_SKIPPED.labels(reason=reason).inc()


def record_ml_shadow(outcome: str, duration: float) -> None:
    allowed = {"agree_flag", "agree_clear", "ml_only", "rules_only", "unsupported", "unavailable"}
    ML_SHADOW_OUTCOMES.labels(outcome=outcome if outcome in allowed else "unavailable").inc()
    ML_SHADOW_DURATION.observe(duration)


def record_history_failure() -> None:
    HISTORY_STORE_FAILURES.inc()


def record_readiness(ready: bool) -> None:
    READINESS_CHECKS.labels(result="ready" if ready else "not_ready").inc()


def record_unhandled_exception() -> None:
    UNHANDLED_EXCEPTIONS.inc()


def init_metrics(app: Flask) -> None:
    """Record request metrics and register /metrics (enabled by METRICS_TOKEN)."""
    from app.services import threat_classifier

    BUILD_INFO.labels(version=__version__).set(1)
    threat_classifier.set_ai_event_sink(record_ai_call)
    limiter = app.extensions.get("rate_limiter")
    if limiter is not None:
        limiter.use_event_sink(record_limiter_event)

    @app.after_request
    def record_request(response: Response) -> Response:
        endpoint = request.endpoint or "unmatched"
        method = request.method if request.method in METHODS else "other"
        HTTP_REQUESTS.labels(endpoint=endpoint, method=method, status_class=status_class(response.status_code)).inc()
        started = getattr(g, "request_started_at", None)
        if started is not None:
            HTTP_DURATION.labels(endpoint=endpoint).observe(time.perf_counter() - started)
        database = current_app.extensions.get("database")
        if database is not None:
            pool = database.engine.pool
            try:
                DB_POOL_CONNECTIONS.labels(state="in_use").set(pool.checkedout())
                DB_POOL_CONNECTIONS.labels(state="idle").set(pool.checkedin())
                DB_POOL_OVERFLOW.set(max(0, pool.overflow()))
            except Exception:  # noqa: BLE001 -- a pool without these counters (tests) is fine
                pass
        return response

    app.register_blueprint(metrics_bp)


# gunicorn.conf.py's master folds dead workers' files into archive files
# under an exclusive lock on this file; a scrape holds it shared, so it never
# reads a directory in the middle of that (a vanished file or a value
# counted twice).
ARCHIVE_LOCK = ".archive.lock"


@contextmanager
def _archive_lock_shared() -> Iterator[None]:
    try:
        import fcntl
    except ImportError:  # not POSIX: no Gunicorn master archiving concurrently
        yield
        return
    path = os.path.join(os.environ["PROMETHEUS_MULTIPROC_DIR"].strip(), ARCHIVE_LOCK)
    with open(path, "a") as handle:
        fcntl.flock(handle, fcntl.LOCK_SH)
        yield


def _exposition() -> bytes:
    if not MULTIPROCESS:
        return generate_latest(_registry())
    with _archive_lock_shared():
        return generate_latest(_registry())


def _registry():
    if MULTIPROCESS:
        from prometheus_client import multiprocess

        registry = CollectorRegistry()
        multiprocess.MultiProcessCollector(registry)
        return registry
    from prometheus_client import REGISTRY

    return REGISTRY


def _authorized() -> None:
    token = current_app.config.get("METRICS_TOKEN")
    if not token:
        raise NotFound()  # disabled: indistinguishable from a missing route
    supplied = request.headers.get("Authorization", "")
    scheme, _, value = supplied.partition(" ")
    if scheme.lower() != "bearer" or not hmac.compare_digest(value.strip().encode(), token.encode()):
        current_app.logger.warning("metrics_unauthorized", extra={"request_id": getattr(g, "request_id", None)})
        raise Unauthorized()


@metrics_bp.route("/metrics", methods=["GET"])
@public_endpoint  # its own bearer token instead of a session
def metrics_route():
    _authorized()
    response = Response(_exposition(), mimetype=CONTENT_TYPE_LATEST)
    response.headers["Cache-Control"] = "no-store"
    return response
