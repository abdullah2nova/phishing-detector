"""Request-level security controls implemented without external dependencies."""

from __future__ import annotations

import re
import time
import uuid

from flask import Flask, Response, current_app, g, request
from werkzeug.exceptions import RequestEntityTooLarge

# InMemoryRateLimiter stays importable from here for existing callers.
from app.limits import AiDecision, InMemoryRateLimiter, RateLimiter, client_network, create_rate_limiter  # noqa: F401

REQUEST_ID_PATTERN = re.compile(r"^[A-Za-z0-9_-]{8,64}$")
# Endpoints that run the analysis engine. They share one per-client-network
# budget (RATE_LIMIT per minute) and one per-account budget (USER_RATE_LIMIT),
# so switching endpoints does not double either.
ANALYSIS_ENDPOINTS = frozenset({"analyze.analyze_message_route", "url_check.url_check_route"})


def analysis_identity() -> str:
    """Who an analysis counts against: the signed-in account, else the client network."""
    from app.auth.runtime import auth_enabled, current_principal

    if auth_enabled():
        principal = current_principal()
        if principal is not None:
            return f"user:{principal.user_id}"
    return f"net:{client_network(request.remote_addr)}"


def ai_budget_allows() -> bool:
    """Reserve one AI call against the shared budgets, or say why not.

    The AI provider is billed per call, and every client shares one account,
    so per-client rate limits alone do not cap the bill. One reservation
    counts against AI_MAX_CALLS_PER_MINUTE and AI_MAX_CALLS_PER_DAY (every
    client together) and AI_MAX_CALLS_PER_USER_PER_DAY (this account, or this
    client network without sign-in) -- all or none. With the database backend
    the budgets are shared by every process and instance. If the budget
    cannot be checked, no AI call is made (fails closed). Analyses still
    complete without AI; set a hard spend limit at the provider as well.
    """
    return ai_budget_decision().allowed


def ai_budget_decision() -> AiDecision:
    """Reserve one AI call (see ``ai_budget_allows``) and return the decision with its reason."""
    limiter: RateLimiter = current_app.extensions["rate_limiter"]
    config = current_app.config
    request_id = getattr(g, "request_id", None)
    decision = limiter.reserve_ai_call(
        per_minute=config["AI_MAX_CALLS_PER_MINUTE"],
        per_day=config["AI_MAX_CALLS_PER_DAY"],
        per_identity_per_day=config.get("AI_MAX_CALLS_PER_USER_PER_DAY", 0),
        identity=analysis_identity(),
        request_id=request_id,
    )
    if not decision.allowed:
        from app.observability import record_ai_skipped

        record_ai_skipped(decision.reason or "unknown")
        if decision.reason != "unavailable":
            current_app.logger.warning("ai_budget_exhausted", extra={"request_id": request_id,
                                                                     "reason": decision.reason})
    return decision


def init_request_security(app: Flask) -> None:
    """Register request limits, correlation IDs, safe headers, and logging."""
    app.extensions["rate_limiter"] = create_rate_limiter(app)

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
            # Before authentication, so a flood is refused without a session lookup.
            limiter: RateLimiter = current_app.extensions["rate_limiter"]
            limiter.check(f"analysis:{client_network(request.remote_addr)}", current_app.config["RATE_LIMIT"],
                          request_id=g.request_id)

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


def init_user_limits(app: Flask) -> None:
    """Per-account analysis limit (USER_RATE_LIMIT per minute), after authentication.

    Registered after the access-policy hook, so the caller is known. Applies to
    every analysis endpoint through one shared key.
    """

    @app.before_request
    def enforce_user_analysis_limit() -> None:
        limit = current_app.config.get("USER_RATE_LIMIT", 0)
        if not limit or request.method != "POST" or request.endpoint not in ANALYSIS_ENDPOINTS:
            return
        from app.auth.runtime import auth_enabled, current_principal

        if not auth_enabled():
            return
        principal = current_principal()
        if principal is None:
            return  # the access policy has already refused the request
        limiter: RateLimiter = current_app.extensions["rate_limiter"]
        limiter.check(f"analysis-user:{principal.user_id}", limit, request_id=g.request_id)
