"""Health endpoints for deployment checks.

/health         liveness (unchanged contract): the process is up. Never touches the database.
/health/live    alias of /health for orchestrators that expect a /live path.
/health/ready   readiness: dependencies needed to serve traffic are usable. With
                DB_REQUIRE_ROW_SECURITY (production default) it also requires the
                runtime role to be held to row-level security, and identity trust
                (migration 0004) to be in force: no direct identity writes, no
                password-hash or key access, and the configured key installed.

Responses never include versions, hosts, connection strings or error text.
"""

from __future__ import annotations

from flask import Blueprint, current_app, g, jsonify

from app.auth.policy import public_endpoint
from app.observability import record_readiness

health_bp = Blueprint("health", __name__)


@health_bp.route("/health", methods=["GET"])
@public_endpoint
def health_route():
    """Return a minimal response without exposing configuration or internals."""
    return jsonify({"status": "ok"}), 200


@health_bp.route("/health/live", methods=["GET"])
@public_endpoint
def liveness_route():
    return jsonify({"status": "ok"}), 200


@health_bp.route("/health/ready", methods=["GET"])
@public_endpoint
def readiness_route():
    database = current_app.extensions.get("database")
    if database is None:
        # In-memory history has no external dependency.
        record_readiness(True)
        return jsonify({"status": "ready", "checks": {"database": "not_configured"}}), 200

    from app.db.schema import schema_state

    try:
        state = schema_state(database.current_revision())
    except Exception as exc:  # noqa: BLE001 -- a probe must answer, never raise
        current_app.logger.warning("readiness_database_unavailable", extra={
            "request_id": getattr(g, "request_id", None),
            "error_type": type(exc).__name__,
        })
        record_readiness(False)
        return jsonify({"status": "not_ready", "checks": {"database": "unavailable"}}), 503

    checks = {"database": "ok", "schema": state}
    ready = state in ("ok", "unknown")
    if current_app.config.get("DB_REQUIRE_ROW_SECURITY"):
        try:
            checks["row_security"] = database.row_security_state()
        except Exception as exc:  # noqa: BLE001 -- a probe must answer, never raise
            current_app.logger.warning("readiness_row_security_unknown", extra={
                "request_id": getattr(g, "request_id", None),
                "error_type": type(exc).__name__,
            })
            checks["row_security"] = "unknown"
        try:
            checks["identity_trust"] = database.identity_trust_state()
        except Exception as exc:  # noqa: BLE001 -- a probe must answer, never raise
            current_app.logger.warning("readiness_identity_trust_unknown", extra={
                "request_id": getattr(g, "request_id", None),
                "error_type": type(exc).__name__,
            })
            checks["identity_trust"] = "unknown"
        ready = ready and checks["row_security"] == "enforced" and checks["identity_trust"] == "enforced"
    record_readiness(ready)
    return jsonify({"status": "ready" if ready else "not_ready", "checks": checks}), 200 if ready else 503
