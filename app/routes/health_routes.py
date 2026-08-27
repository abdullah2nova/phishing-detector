"""Lightweight liveness endpoint for deployment checks."""

from __future__ import annotations

from flask import Blueprint, jsonify

health_bp = Blueprint("health", __name__)


@health_bp.route("/health", methods=["GET"])
def health_route():
    """Return a minimal response without exposing configuration or internals."""
    return jsonify({"status": "ok"}), 200
