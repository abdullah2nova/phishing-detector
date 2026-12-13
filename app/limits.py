"""Rate limits and the AI budget, shared by every process that serves the API.

Three kinds of limit, kept apart on purpose:

=========  =====================================  ===================================
Level      Counted per                            Settings
=========  =====================================  ===================================
IP         client network: the IPv4 address, or   RATE_LIMIT (analysis), AUTH_*_RATE_LIMIT
           the /64 of an IPv6 address
User       signed-in account                      USER_RATE_LIMIT (analysis),
                                                  AI_MAX_CALLS_PER_USER_PER_DAY, password changes
Global     the whole service                      AI_MAX_CALLS_PER_MINUTE, AI_MAX_CALLS_PER_DAY
=========  =====================================  ===================================

Backends (RATE_LIMIT_BACKEND):

* ``database`` -- counters in PostgreSQL (migration 0005): one count for all
  Gunicorn workers and all instances. The default whenever history lives in
  PostgreSQL. Buckets are HMAC-SHA256 digests keyed from SECRET_KEY, so the
  table never holds an IP address, user ID or email address.
* ``memory`` -- per-process counters (development, tests, single-process
  deployments without a database). Limits multiply by the number of processes.

When the database cannot be asked (RATE_LIMIT_FAILURE_MODE):

* the AI budget always fails closed: no AI call is made, the analysis still
  completes with the rule-based layers;
* request limits answer 503 (``closed``, the production default) or fall back
  to per-process counters (``local``). Either way the event is logged at
  ERROR level every time and counted, never silent.
"""

from __future__ import annotations

import hashlib
import hmac
import ipaddress
import logging
import threading
import time
from collections import defaultdict, deque
from dataclasses import dataclass
from typing import Callable, Sequence

from werkzeug.exceptions import ServiceUnavailable, TooManyRequests

FAILURE_MODES = ("closed", "local")
BACKENDS = ("memory", "database")

# How often (seconds) one process deletes expired database counters, and how many per call.
PURGE_INTERVAL_SECONDS = 300.0
PURGE_BATCH = 5_000


class LimitBackendUnavailable(RuntimeError):
    """The shared counter store could not answer (database down, timeout, lock wait)."""


@dataclass(frozen=True)
class Bucket:
    """One counter: ``limit`` hits per fixed ``window_seconds`` for ``key``."""

    key: str
    limit: int
    window_seconds: int


def client_network(remote_addr: str | None) -> str:
    """The identifier IP-level limits count per.

    An IPv6 client usually controls a whole /64, so counting per address would
    let it rotate addresses and never be limited: IPv6 is counted per /64.
    IPv4-mapped IPv6 addresses count as the IPv4 address. Anything unparsable
    shares one ``unknown`` bucket.
    """
    try:
        address = ipaddress.ip_address((remote_addr or "").strip())
    except ValueError:
        return "unknown"
    if isinstance(address, ipaddress.IPv6Address):
        if address.ipv4_mapped is not None:
            return str(address.ipv4_mapped)
        return str(ipaddress.IPv6Network((address, 64), strict=False))
    return str(address)


class InMemoryRateLimiter:
    """A bounded, thread-safe sliding-window limiter for a single process."""

    # Above this many tracked keys, idle ones are dropped so that a flood of
    # distinct clients (or email addresses) cannot grow memory without bound.
    MAX_TRACKED_KEYS = 10_000
    backend_name = "memory"

    def __init__(self) -> None:
        self._requests: dict[str, deque[float]] = defaultdict(deque)
        self._lock = threading.Lock()
        self._longest_window = 60.0

    def take(self, buckets: Sequence[Bucket], now: float | None = None) -> int:
        """Count one hit in every bucket, or in none: 0 when allowed, else the 1-based full bucket."""
        current_time = time.monotonic() if now is None else now
        with self._lock:
            if len(self._requests) > self.MAX_TRACKED_KEYS:
                self._prune(current_time)
            windows = []
            for position, bucket in enumerate(buckets, start=1):
                self._longest_window = max(self._longest_window, float(bucket.window_seconds))
                timestamps = self._requests[_memory_key(bucket)]
                cutoff = current_time - bucket.window_seconds
                while timestamps and timestamps[0] <= cutoff:
                    timestamps.popleft()
                if len(timestamps) >= bucket.limit:
                    return position
                windows.append(timestamps)
            for timestamps in windows:
                timestamps.append(current_time)
            return 0

    def _prune(self, current_time: float) -> None:
        stale_before = current_time - self._longest_window
        for key in [key for key, stamps in self._requests.items() if not stamps or stamps[-1] <= stale_before]:
            del self._requests[key]

    # The single-bucket interface the rest of the application uses.
    def allow(self, key: str, limit: int, now: float | None = None, *, window_seconds: float = 60.0) -> bool:
        if limit <= 0:
            return True
        return self.take([Bucket(key, limit, int(window_seconds))], now) == 0

    def check(self, key: str, limit: int, now: float | None = None, *, window_seconds: float = 60.0) -> None:
        if not self.allow(key, limit, now, window_seconds=window_seconds):
            raise TooManyRequests(description="Rate limit exceeded. Please try again later.")


def _memory_key(bucket: Bucket) -> str:
    return f"{bucket.window_seconds}|{bucket.key}"


_TAKE = "SELECT phishguard_limits.take(:buckets, :limits, :windows)"
_PURGE = "SELECT phishguard_limits.purge_expired(:max_rows)"


class PostgresRateLimiter:
    """Fixed-window counters in PostgreSQL (migration 0005), shared by every process.

    One short transaction per decision, on the application's own connection
    pool, without the row-level security context (the counters need none:
    the runtime role may only call the two functions). ``take()`` turns
    ``synchronous_commit`` off for its own transaction: a database crash may
    forget the last few counted hits, which is acceptable for a limiter and
    saves a disk flush per request.
    """

    backend_name = "database"

    def __init__(self, engine, secret: bytes, logger: logging.Logger | None = None,
                 clock: Callable[[], float] = time.monotonic) -> None:
        self._engine = engine
        # A key of its own, derived from SECRET_KEY: bucket digests reveal nothing
        # and cannot be computed by someone who only sees the database.
        self._key = hmac.new(secret, b"phishguard rate-limit buckets v1", hashlib.sha256).digest()
        self._logger = logger or logging.getLogger(__name__)
        self._clock = clock
        self._next_purge = clock() + PURGE_INTERVAL_SECONDS
        self._purge_lock = threading.Lock()

    def digest(self, bucket: Bucket) -> bytes:
        message = f"{bucket.window_seconds}|{bucket.key}".encode("utf-8")
        return hmac.new(self._key, message, hashlib.sha256).digest()

    def take(self, buckets: Sequence[Bucket], now: float | None = None) -> int:
        from sqlalchemy import text
        from sqlalchemy.exc import SQLAlchemyError

        if not buckets:
            return 0
        try:
            with self._engine.begin() as connection:
                result = connection.execute(text(_TAKE), {
                    "buckets": [self.digest(bucket) for bucket in buckets],
                    "limits": [int(bucket.limit) for bucket in buckets],
                    "windows": [int(bucket.window_seconds) for bucket in buckets],
                }).scalar_one()
        except SQLAlchemyError as exc:
            raise LimitBackendUnavailable(type(exc).__name__) from exc
        self._maybe_purge()
        return int(result)

    def purge_expired(self, max_rows: int = PURGE_BATCH) -> int:
        from sqlalchemy import text

        with self._engine.begin() as connection:
            return int(connection.execute(text(_PURGE), {"max_rows": max_rows}).scalar_one())

    def _maybe_purge(self) -> None:
        """Delete expired counters now and then; never fails a request."""
        if self._clock() < self._next_purge or not self._purge_lock.acquire(blocking=False):
            return
        try:
            self._next_purge = self._clock() + PURGE_INTERVAL_SECONDS
            deleted = self.purge_expired()
            if deleted:
                self._logger.info("rate_limit_counters_purged", extra={"deleted_rows": deleted})
        except Exception as exc:  # noqa: BLE001 -- housekeeping only
            self._logger.warning("rate_limit_purge_failed", extra={"error_type": type(exc).__name__})
        finally:
            self._purge_lock.release()

    def allow(self, key: str, limit: int, now: float | None = None, *, window_seconds: float = 60.0) -> bool:
        if limit <= 0:
            return True
        return self.take([Bucket(key, limit, int(window_seconds))]) == 0


AI_SCOPES = ("minute", "day", "user")


@dataclass(frozen=True)
class AiDecision:
    allowed: bool
    # None when allowed; else "minute", "day", "user" (a budget is used up) or
    # "unavailable" (the budget could not be checked).
    reason: str | None = None


class RateLimiter:
    """What the application talks to (``app.extensions["rate_limiter"]``).

    Wraps a backend and applies the failure policy. ``events`` receives
    ``(kind, detail)`` pairs for metrics: ("decision", "<scope>:allowed|denied"),
    ("backend_error", "closed|local|ai").
    """

    def __init__(self, backend, *, failure_mode: str = "closed", logger: logging.Logger | None = None,
                 events: Callable[[str, str], None] | None = None) -> None:
        if failure_mode not in FAILURE_MODES:
            raise ValueError(f"Unknown rate-limit failure mode: {failure_mode!r}.")
        self.backend = backend
        self.failure_mode = failure_mode
        self._fallback = InMemoryRateLimiter()
        self._logger = logger or logging.getLogger(__name__)
        self._events = events or (lambda kind, detail: None)

    @property
    def backend_name(self) -> str:
        return self.backend.backend_name

    def use_event_sink(self, sink: Callable[[str, str], None]) -> None:
        self._events = sink

    def allow(self, key: str, limit: int, now: float | None = None, *, window_seconds: float = 60.0,
              request_id: str | None = None) -> bool:
        """Count one attempt for ``key``; False when its allowance is used up.

        Raises 503 when the shared store is unavailable and the failure mode is ``closed``.
        """
        if limit <= 0:
            return True
        scope = _scope_of(key)
        bucket = Bucket(key, int(limit), int(window_seconds))
        try:
            allowed = self.backend.take([bucket], now) == 0
        except LimitBackendUnavailable as exc:
            allowed = self._on_backend_failure(bucket, now, exc, request_id)
        self._events("decision", f"{scope}:{'allowed' if allowed else 'denied'}")
        return allowed

    def check(self, key: str, limit: int, now: float | None = None, *, window_seconds: float = 60.0,
              request_id: str | None = None) -> None:
        if not self.allow(key, limit, now, window_seconds=window_seconds, request_id=request_id):
            raise TooManyRequests(description="Rate limit exceeded. Please try again later.")

    def _on_backend_failure(self, bucket: Bucket, now: float | None, exc: LimitBackendUnavailable,
                            request_id: str | None) -> bool:
        self._events("backend_error", self.failure_mode)
        self._logger.error("rate_limit_backend_unavailable", extra={
            "request_id": request_id,
            "error_type": str(exc) or type(exc).__name__,
            "reason": "fallback_local" if self.failure_mode == "local" else "fail_closed",
        })
        if self.failure_mode == "local":
            return self._fallback.take([bucket], now) == 0
        raise ServiceUnavailable(description="Service temporarily unavailable.")

    def reserve_ai_call(self, *, per_minute: int, per_day: int, per_identity_per_day: int,
                        identity: str, request_id: str | None = None) -> AiDecision:
        """Reserve one AI call against every budget at once, or none of them.

        Fails closed: if the counters cannot be checked, no AI call is made.
        A limit of 0 means "no cap" for that budget.
        """
        candidates = (
            ("minute", Bucket("ai:all-clients:minute", per_minute, 60)),
            ("day", Bucket("ai:all-clients:day", per_day, 86_400)),
            ("user", Bucket(f"ai:identity:{identity}:day", per_identity_per_day, 86_400)),
        )
        active = [(name, bucket) for name, bucket in candidates if bucket.limit > 0]
        if not active:
            return AiDecision(True)
        try:
            denied = self.backend.take([bucket for _, bucket in active])
        except LimitBackendUnavailable as exc:
            self._events("backend_error", "ai")
            self._logger.error("rate_limit_backend_unavailable", extra={
                "request_id": request_id,
                "error_type": str(exc) or type(exc).__name__,
                "reason": "ai_skipped",
            })
            return AiDecision(False, "unavailable")
        if denied:
            return AiDecision(False, active[denied - 1][0])
        return AiDecision(True)


def _scope_of(key: str) -> str:
    """A low-cardinality label for metrics: never the client part of the key."""
    parts = key.split(":")
    if parts[0] in ("auth", "mail") and len(parts) > 2:
        return f"{parts[0]}:{parts[1]}"
    return parts[0]


def limit_secret(app_config) -> tuple[bytes, bool]:
    """The secret bucket digests are keyed from, and whether it is a real one.

    SECRET_KEY when configured (always in production). Without one, digests
    still hide raw identifiers but anyone with the code could test guesses,
    so the caller logs a warning.
    """
    secret = app_config.get("SECRET_KEY")
    if secret:
        return str(secret).encode("utf-8"), True
    return b"phishguard-development-rate-limit-key", False


def create_rate_limiter(app) -> RateLimiter:
    """Build the limiter ``app`` is configured for (after the history store, which owns the engine)."""
    config = app.config
    backend_name = config.get("RATE_LIMIT_BACKEND") or (
        "database" if app.extensions.get("database") is not None else "memory"
    )
    failure_mode = config.get("RATE_LIMIT_FAILURE_MODE") or (
        "closed" if config.get("ENVIRONMENT") == "production" else "local"
    )
    if backend_name == "database":
        database = app.extensions.get("database")
        if database is None:
            raise RuntimeError("RATE_LIMIT_BACKEND=database needs the PostgreSQL backend (DATABASE_URL).")
        secret, real = limit_secret(config)
        if not real:
            app.logger.warning("rate_limit_keys_unsalted", extra={"reason": "SECRET_KEY is not set"})
        backend = PostgresRateLimiter(database.engine, secret, logger=app.logger)
    else:
        backend = InMemoryRateLimiter()
        if config.get("ENVIRONMENT") == "production":
            app.logger.warning("rate_limit_backend_per_process", extra={
                "reason": "limits and the AI budget multiply by workers and instances",
            })
    app.logger.info("rate_limit_backend_selected", extra={"reason": f"{backend_name} failure_mode={failure_mode}"})
    return RateLimiter(backend, failure_mode=failure_mode, logger=app.logger)
