"""Health endpoints for deployment checks.

/health         liveness (unchanged contract): the process is up. Never touches the database.
/health/live    alias of /health for orchestrators that expect a /live path.
/health/ready   readiness: dependencies needed to serve traffic are usable.

Responses never include versions, hosts, connection strings or error text.
"""

from __future__ import annotations

from flask import Blueprint, current_app, g, jsonify

health_bp = Blueprint("health", __name__)


@health_bp.route("/health", methods=["GET"])
def health_route():
    """Return a minimal response without exposing configuration or internals."""
    return jsonify({"status": "ok"}), 200


@health_bp.route("/health/live", methods=["GET"])
def liveness_route():
    return jsonify({"status": "ok"}), 200


@health_bp.route("/health/ready", methods=["GET"])
def readiness_route():
    database = current_app.extensions.get("database")
    if database is None:
        # In-memory history has no external dependency.
        return jsonify({"status": "ready", "checks": {"database": "not_configured"}}), 200

    from app.db.schema import schema_state

    try:
        state = schema_state(database.current_revision())
    except Exception as exc:  # noqa: BLE001 -- a probe must answer, never raise
        current_app.logger.warning("readiness_database_unavailable", extra={
            "request_id": getattr(g, "request_id", None),
            "error_type": type(exc).__name__,
        })
        return jsonify({"status": "not_ready", "checks": {"database": "unavailable"}}), 503

    if state in ("ok", "unknown"):
        return jsonify({"status": "ready", "checks": {"database": "ok", "schema": state}}), 200
    return jsonify({"status": "not_ready", "checks": {"database": "ok", "schema": state}}), 503
