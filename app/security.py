"""Request-level security controls implemented without external dependencies."""

from __future__ import annotations

import re
import threading
import time
import uuid
from collections import defaultdict, deque

from flask import Flask, Response, current_app, g, request
from werkzeug.exceptions import RequestEntityTooLarge, TooManyRequests

REQUEST_ID_PATTERN = re.compile(r"^[A-Za-z0-9_-]{8,64}$")
# Endpoints that run the analysis engine. They share one per-client budget
# (RATE_LIMIT per minute), so switching endpoints does not double it.
ANALYSIS_ENDPOINTS = frozenset({"analyze.analyze_message_route", "url_check.url_check_route"})


class InMemoryRateLimiter:
    """A bounded, thread-safe sliding-window limiter for a single process.

    This is intentionally a baseline safeguard. Multi-instance deployments
    should replace it with a shared store-backed limiter at the edge/proxy.
    """

    # Above this many tracked keys, idle ones are dropped so that a flood of
    # distinct clients (or email addresses) cannot grow memory without bound.
    MAX_TRACKED_KEYS = 10_000

    def __init__(self) -> None:
        self._requests: dict[str, deque[float]] = defaultdict(deque)
        self._lock = threading.Lock()
        self._longest_window = 60.0

    def check(self, key: str, limit: int, now: float | None = None, *, window_seconds: float = 60.0) -> None:
        """Raise 429 when ``key`` has used up its allowance for the window."""
        if not self.allow(key, limit, now, window_seconds=window_seconds):
            raise TooManyRequests(description="Rate limit exceeded. Please try again later.")

    def allow(self, key: str, limit: int, now: float | None = None, *, window_seconds: float = 60.0) -> bool:
        """Record one attempt for ``key`` and say whether it was within the limit."""
        if limit <= 0:
            return True
        current_time = time.monotonic() if now is None else now
        cutoff = current_time - window_seconds
        with self._lock:
            self._longest_window = max(self._longest_window, window_seconds)
            if len(self._requests) > self.MAX_TRACKED_KEYS:
                self._prune(current_time)
            timestamps = self._requests[key]
            while timestamps and timestamps[0] <= cutoff:
                timestamps.popleft()
            if len(timestamps) >= limit:
                return False
            timestamps.append(current_time)
            return True

    def _prune(self, current_time: float) -> None:
        stale_before = current_time - self._longest_window
        for key in [key for key, stamps in self._requests.items() if not stamps or stamps[-1] <= stale_before]:
            del self._requests[key]


def ai_budget_allows() -> bool:
    """Spend one call of this process's AI budget, or say it is used up.

    The AI provider is billed per call, and every client shares one account,
    so per-client rate limits alone do not cap the bill: AI_MAX_CALLS_PER_DAY
    and AI_MAX_CALLS_PER_MINUTE cap all clients together. The budget is per
    process (multiply by workers and instances); set a hard spend limit at the
    provider as well. When it is used up, analyses still complete without AI.
    """
    limiter: InMemoryRateLimiter = current_app.extensions["rate_limiter"]
    config = current_app.config
    for key, limit, window in (
        ("ai:all-clients:day", config["AI_MAX_CALLS_PER_DAY"], 86_400.0),
        ("ai:all-clients:minute", config["AI_MAX_CALLS_PER_MINUTE"], 60.0),
    ):
        if not limiter.allow(key, limit, window_seconds=window):
            current_app.logger.warning("ai_budget_exhausted", extra={
                "request_id": getattr(g, "request_id", None),
                "reason": key.rsplit(":", 1)[-1],
            })
            return False
    return True


def init_request_security(app: Flask) -> None:
    """Register request limits, correlation IDs, safe headers, and logging."""
    app.extensions["rate_limiter"] = InMemoryRateLimiter()

    @app.before_request
    def enforce_request_controls() -> None:
        supplied_request_id = request.headers.get("X-Request-ID", "")
        g.request_id = (
            supplied_request_id
            if REQUEST_ID_PATTERN.fullmatch(supplied_request_id)
            else uuid.uuid4().hex
        )
        g.request_started_at = time.perf_counter()

        content_length = request.content_length
        if content_length is not None and content_length > current_app.config["MAX_CONTENT_LENGTH"]:
            raise RequestEntityTooLarge()

        if request.method == "POST" and request.endpoint in ANALYSIS_ENDPOINTS:
            limiter: InMemoryRateLimiter = current_app.extensions["rate_limiter"]
            limiter.check(f"analysis:{request.remote_addr or 'unknown'}", current_app.config["RATE_LIMIT"])

    @app.after_request
    def add_security_headers_and_log(response: Response) -> Response:
        request_id = getattr(g, "request_id", None)
        if request_id:
            response.headers["X-Request-ID"] = request_id

        started_at = getattr(g, "request_started_at", None)
        if started_at is not None:
            processing_time_ms = round((time.perf_counter() - started_at) * 1000, 2)
            response.headers["X-Process-Time-Ms"] = str(processing_time_ms)
        else:
            processing_time_ms = None

        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
        response.headers["Permissions-Policy"] = "camera=(), geolocation=(), microphone=()"
        response.headers["Content-Security-Policy"] = (
            "default-src 'self'; style-src 'self'; base-uri 'self'; frame-ancestors 'none'; "
            "object-src 'none'; form-action 'self'"
        )
        if request.path.startswith("/api/") and "Cache-Control" not in response.headers:
            # Account data, CSRF tokens and analyzed messages: never cache them
            # in the browser or any shared proxy.
            response.headers["Cache-Control"] = "no-store"

        if current_app.config["HSTS_ENABLED"]:
            response.headers["Strict-Transport-Security"] = "max-age=31536000; includeSubDomains"

        origin = request.headers.get("Origin")
        if origin and origin in current_app.config["CORS_ORIGINS"]:
            response.headers["Access-Control-Allow-Origin"] = origin
            response.headers["Access-Control-Allow-Methods"] = "GET, POST, OPTIONS"
            response.headers["Access-Control-Allow-Headers"] = "Content-Type, X-Request-ID"
            response.headers["Vary"] = "Origin"

        current_app.logger.info(
            "request_completed",
            extra={
                "request_id": request_id,
                "endpoint": request.endpoint or "unknown",
                "method": request.method,
                "status": response.status_code,
                "processing_time_ms": processing_time_ms,
            },
        )
        return response
