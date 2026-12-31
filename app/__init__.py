"""Flask application factory and shared request/error setup."""

from __future__ import annotations

import json
import logging
from datetime import datetime, timezone

from flask import Flask, g, jsonify
from werkzeug.exceptions import HTTPException
from werkzeug.utils import import_string

from app.auth import init_auth
from app.security import init_request_security, init_user_limits
from app.services.history_service import create_history_store
from app.utils.errors import AppError


# Allow-listed structured fields. Anything else attached to a log record is
# dropped, so request bodies, SQL parameters or credentials cannot leak.
LOG_FIELDS = (
    "request_id",
    "endpoint",
    "method",
    "status",
    "processing_time_ms",
    "error_type",
    "error_location",
    "sqlstate",
    "database",
    "schema",
    "duration_ms",
    "statement",
    "deleted_rows",
    "cutoff",
    "retention_days",
    "history_backend",
    "user_id",
    "reason",
    "permission",
    "email_provider",
)


class JsonLogFormatter(logging.Formatter):
    """Emit compact structured logs without request payloads or secrets."""

    def format(self, record: logging.LogRecord) -> str:
        payload: dict[str, object] = {
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "level": record.levelname,
            "message": record.getMessage(),
        }
        for field in LOG_FIELDS:
            value = getattr(record, field, None)
            if value is not None:
                payload[field] = value
        return json.dumps(payload, ensure_ascii=False)


def create_app(config_object: str | object | None = None) -> Flask:
    """Create and configure a PhishGuard Flask application."""
    app = Flask(__name__)

    if config_object is None:
        from config import get_config

        config_object = get_config()
    app.config.from_object(config_object)

    config_class = import_string(config_object) if isinstance(config_object, str) else config_object
    if config_class is not None and hasattr(config_class, "validate"):
        config_class.validate()

    _configure_logging(app)
    app.extensions["history_store"] = create_history_store(app)
    app.logger.info("history_backend_selected", extra={
        "history_backend": app.extensions["history_store"].backend_name,
    })
    init_request_security(app)
    init_auth(app)
    init_user_limits(app)
    _trust_proxy_headers(app)
    _register_blueprints(app)
    _register_error_handlers(app)
    _init_metrics(app)
    from app.ml_shadow import init_shadow

    init_shadow(app)
    _register_cli(app)

    return app


def _configure_logging(app: Flask) -> None:
    level = getattr(logging, app.config["LOG_LEVEL"], logging.INFO)
    app.logger.setLevel(level)
    formatter = JsonLogFormatter()
    for handler in app.logger.handlers:
        handler.setFormatter(formatter)
    app.logger.propagate = False


def _trust_proxy_headers(app: Flask) -> None:
    """Honour X-Forwarded-* from exactly TRUSTED_PROXY_COUNT proxies.

    Rate limits, session records and the audit trail key on the client IP;
    behind a proxy the socket address would be the proxy's for everyone.
    Trusting more hops than really exist would let clients spoof their IP,
    so this stays off unless configured.
    """
    hops = app.config.get("TRUSTED_PROXY_COUNT", 0)
    if hops:
        from werkzeug.middleware.proxy_fix import ProxyFix

        app.wsgi_app = ProxyFix(app.wsgi_app, x_for=hops, x_proto=hops, x_host=hops)  # type: ignore[method-assign]


def _register_blueprints(app: Flask) -> None:
    from app.routes.analyze_routes import analyze_bp
    from app.routes.auth_routes import auth_bp
    from app.routes.health_routes import health_bp
    from app.routes.history_routes import history_bp
    from app.routes.index_routes import index_bp
    from app.routes.samples_routes import samples_bp
    from app.routes.stats_routes import stats_bp
    from app.routes.url_routes import url_bp

    app.register_blueprint(index_bp)
    app.register_blueprint(health_bp)
    app.register_blueprint(analyze_bp)
    app.register_blueprint(url_bp)
    app.register_blueprint(history_bp)
    app.register_blueprint(stats_bp)
    app.register_blueprint(samples_bp)
    # /api/auth/session always answers, so the console can tell which mode it is in.
    app.register_blueprint(auth_bp)
    if app.config["AUTH_ENABLED"]:
        from app.routes.account_routes import account_bp
        from app.routes.admin_routes import admin_bp

        app.register_blueprint(account_bp)
        app.register_blueprint(admin_bp)
        if app.config.get("ENABLE_SOC_INCIDENTS", False):
            from app.routes.soc_routes import soc_bp

            app.register_blueprint(soc_bp)


def _init_metrics(app: Flask) -> None:
    from app.observability import init_metrics

    init_metrics(app)


def _register_cli(app: Flask) -> None:
    from app.auth.cli import auth_cli, users_cli
    from app.db.cli import db_cli, history_cli

    app.cli.add_command(db_cli)
    app.cli.add_command(history_cli)
    app.cli.add_command(users_cli)
    app.cli.add_command(auth_cli)


def _error_response(status_code: int, code: str, message: str, error_type: str) -> tuple:
    request_id = getattr(g, "request_id", None)
    return jsonify({
        "error": {
            "message": message,
            "type": error_type,
            "code": code,
        },
        "meta": {"request_id": request_id},
    }), status_code


def _register_error_handlers(app: Flask) -> None:
    @app.errorhandler(AppError)
    def handle_app_error(err: AppError):
        return _error_response(err.status_code, err.error_code, err.message, type(err).__name__)

    @app.errorhandler(HTTPException)
    def handle_http_error(err: HTTPException):
        errors = {
            400: ("INVALID_REQUEST", "Invalid request."),
            401: ("UNAUTHORIZED", "Authentication is required."),
            403: ("FORBIDDEN", "You do not have permission to access this resource."),
            404: ("NOT_FOUND", "Not found."),
            405: ("METHOD_NOT_ALLOWED", "Method not allowed."),
            408: ("REQUEST_TIMEOUT", "Request timed out."),
            413: ("REQUEST_TOO_LARGE", "Request body is too large."),
            429: ("RATE_LIMITED", "Too many requests. Please try again later."),
            502: ("EXTERNAL_SERVICE_ERROR", "A required external service is unavailable."),
            503: ("SERVICE_UNAVAILABLE", "Service temporarily unavailable."),
            504: ("GATEWAY_TIMEOUT", "Upstream service timed out."),
        }
        code, message = errors.get(err.code or 500, ("HTTP_ERROR", "Request could not be completed."))
        return _error_response(err.code or 500, code, message, type(err).__name__)

    @app.errorhandler(Exception)
    def handle_unexpected_error(err: Exception):
        # The JSON formatter never prints tracebacks or exception messages: they
        # can quote request data. The type and the innermost frame are enough
        # to find the bug; the client only ever sees the generic message.
        from app.observability import record_unhandled_exception

        record_unhandled_exception()
        app.logger.error("unhandled_exception", extra={
            "request_id": getattr(g, "request_id", None),
            "error_type": type(err).__name__,
            "error_location": _innermost_frame(err),
        })
        return _error_response(500, "INTERNAL_ERROR", "Internal server error.", "InternalServerError")


def _innermost_frame(err: BaseException) -> str | None:
    import traceback
    from pathlib import PurePath

    frames = traceback.extract_tb(err.__traceback__)
    if not frames:
        return None
    frame = frames[-1]
    return f"{PurePath(frame.filename).name}:{frame.lineno} in {frame.name}"
